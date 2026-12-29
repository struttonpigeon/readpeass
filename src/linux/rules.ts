import { isAlert } from '../parser/types';
import type { Line, Scan } from '../parser/types';
import { linesIn, sectionsNamed } from '../rules/match';
import type { Evidence, Rule } from '../rules/types';
import { historyLines, INSTALLED, leadsIn, passwordLines, SAFE_WORDING } from './find';

const SUDO = /^Checking 'sudo -l'/i;
const SUID = /^SUID/i;
const WRITABLE_FILES = /^Interesting (?:GROUP )?writable files/i;
const JOBS = /cron|timer/i;
const SERVICES = /service|socket|systemd/i;
const WRITABLE = /WRITABLE_(?:FILE|EXEC|LISTENER|TIMER_SCRIPT)|WEAK_(?:EXEC_)?PERMS/;

/** Programs that can start a shell or change any file when they run as root (see GTFOBins). */
const SHELL_CAPABLE = new Set((
  'ash awk base32 base64 bash busybox cat chmod chown chroot cp csh curl cut dash date dd diff docker ed emacs env expand expect '
  + 'find flock fmt gawk gdb gimp git grep head ionice ip jq ksh ld.so less logsave lua make mawk more mv nano nawk nice nl nmap node '
  + 'nohup od openssl perl php pico python rlwrap rpm rsync ruby run-parts rvim screen sed setarch sh shuf sort ss start-stop-daemon '
  + 'stdbuf strace systemctl tac tail tar taskset tclsh tee time timeout ul unexpand uniq unshare vi view vim vimdiff watch wget xargs '
  + 'xxd zip zsh zsoelim'
).split(' '));
const MAX_NAME_LENGTH = 100;
/** "python3.8" and "screen-4.5.0" are looked up without their versions. */
const programName = (text: string): string =>
  (/\s(\/\S+)/.exec(` ${text.replace(/^[-\w.+]{10,11}\s/, '')}`)?.[1]?.split('/').at(-1) ?? '').slice(0, MAX_NAME_LENGTH).replace(/[-\d.]+$/, '');

/** linPEAS prints "--->" notes about old problems beside these on every healthy system. */
const NORMALLY_SUID = new Set('at chfn chsh crontab fusermount gpasswd mount newgrp passwd ping pkexec su sudo traceroute umount'.split(' '));
const CORE_ACCOUNT_FILE = /^\s*\/etc\/(?:passwd|shadow|gshadow|sudoers|sudoers\.d(?:\/\S*)?)\s*$/;

const PRIVILEGED_GROUPS = /\((?:sudo|wheel|docker|lxd|lxc|disk|shadow|root)\)/;
const FILE_CAPABILITY = /^\/\S+\s.*cap_(?:setuid|setgid|dac_override|dac_read_search|sys_admin|sys_ptrace|sys_module|chown|fowner|setfcap|sys_rawio)/;
/** These need their capabilities to do their job. */
export const EXPECTED_CAPABILITY = /\/(?:newuidmap|newgidmap|snap-confine|gst-ptp-helper|dumpcap|ping|mtr-packet)\s/;
const SHARED_FOLDER = /(?:^|:)(?:\.|\.\/|\/(?:home|tmp|dev\/shm|var\/tmp)(?:\/[^:]*)?)(?::|$)/;
/** "tar czf x *" lets file names act as options. */
const WILDCARD_COMMAND = /^\s*[\d*@].{0,300}\b(?:tar|chown|chmod|rsync|7z|7za|zip)\s(?:[^|;&]{0,300}\s)?\*(?:\s|$)/;
const SYSTEM_PATH = /^\/(?:etc|bin|sbin|usr\/(?:local\/)?s?bin|usr\/lib\/systemd|lib\/systemd|root|opt|var\/spool\/cron)\b/;

/** Reads "═╣ Question? .... answer", including answers that run onto the next lines. */
const answersIn = (question: RegExp, more?: RegExp) => (scan: Scan): Evidence[] =>
  sectionsNamed(scan, /./).flatMap((section) =>
    section.lines.flatMap((line, index) => {
      const answer = question.exec(line.text) ? line.text.replace(question, '').replace(/^[\s.]*/, '') : '';
      if (!answer || /^No\b/i.test(answer)) return [];
      const rest = more ? section.lines.slice(index + 1) : [];
      const end = rest.findIndex((l) => !more?.test(l.text));
      return [{ sectionTitle: section.title, lines: [line, ...rest.slice(0, end === -1 ? rest.length : end)] }];
    }));

const suidPrograms = (accept: (line: Line) => boolean) => linesIn(SUID, /^[-d]\S{9,10}\s.*\s\//, accept);
const canRunShell = (line: Line): boolean => SHELL_CAPABLE.has(programName(line.text)) || (isAlert(line) && !line.text.includes('--->'));

const LISTED_FILE = /^-[rwxsStT-]{9}\S?\s.*\s\//;
const EMPTY_FILE = /^\S+\s+\d+\s+\S+\s+\S+\s+0\s/;
/** Scripts and saved scans that contain the words "private key", but no key. */
const MENTIONS_KEYS = /linpeas|\.(?:sh|py|rb|pl|js|c|h|go|md|html)$/i;

/** Rules match one section's wording, so most can't be trusted on lines that lost their heading. */
const rule = (details: Omit<Rule, 'needsHeading'>, { distinctive = false } = {}): Rule =>
  (distinctive ? details : { ...details, needsHeading: true });

export const LINUX_RULES: readonly Rule[] = [
  rule({
    id: 'linux-login-guessed',
    title: 'A user’s password was guessed',
    severity: 'critical',
    category: 'Passwords',
    meaning: 'linPEAS tried common passwords and one of them worked.',
    impact: 'Anyone who tries the same password can sign in as that user.',
    verify: 'Sign in as the user with the password shown: `su <user>`',
    fix: 'Change the password to a long, unique one.',
    find: linesIn(/./, /You can login as \S+ using password/i),
  }, { distinctive: true }),
  rule({
    id: 'linux-shadow-readable',
    title: 'The password hash file can be read',
    severity: 'critical',
    category: 'Passwords',
    meaning: 'This user can read /etc/shadow, which holds a protected form of every user’s password.',
    impact: 'Weak passwords can be worked out from it, including root’s.',
    verify: 'See if it opens: `head -n 1 /etc/shadow`',
    fix: 'Let only root and the shadow group read it (mode 640), then change the passwords.',
    find: answersIn(/^.{0,4}Can I read shadow files\?/, /^[\w.-]+:[$!*]/),
  }, { distinctive: true }),
  rule({
    id: 'linux-passwd-writable',
    title: 'Files that control who has access can be changed',
    severity: 'critical',
    category: 'Files',
    meaning: 'This user can edit a file that holds the system’s accounts, passwords or sudo rules.',
    impact: 'Someone could give themselves full root access.',
    verify: 'Check who can write to it: `ls -l <file>`',
    fix: 'Make root the owner, and let only root write to it.',
    find: (scan) => [
      ...linesIn(/./, /\/etc\/(?:passwd|pwd\.db|master\.passwd) is writable|You have write privileges over \/etc\/(?:passwd|shadow|sudoers)/)(scan),
      ...linesIn(WRITABLE_FILES, CORE_ACCOUNT_FILE)(scan),
    ],
  }, { distinctive: true }),
  rule({
    id: 'linux-sudo-nopasswd',
    title: 'Commands can run as another user without a password',
    severity: 'critical',
    category: 'Users',
    meaning: 'A sudo rule lets this user run the listed commands as someone else, usually root, with no password.',
    impact: 'Many everyday programs can open a shell or edit files, which would then happen with root’s rights.',
    verify: 'List your rules with `sudo -l`, then look up each command on GTFOBins.',
    fix: 'Remove the rule, or limit it to a script that only root can edit.',
    find: linesIn(SUDO, /^\s*(?:[%\w.-]{1,64}\s+\S{1,64}\s*=\s*)?\([^)]{1,60}\)\s.*NOPASSWD:/),
  }, { distinctive: true }),
  rule({
    id: 'linux-container-socket',
    title: 'This user can control Docker or LXD',
    severity: 'critical',
    category: 'Users',
    meaning: 'Docker and LXD run as root, and this user can send them commands.',
    impact: 'Someone could start a container that opens the whole system’s files as root.',
    verify: 'See if it answers: `docker ps` or `lxc list`',
    fix: 'Remove the user from the docker or lxd group, or use rootless containers.',
    find: linesIn(/./, /Docker related socket \(.+\) is writable|Current user can write to \S*lxd|Current user belongs to the lxd group|Am I inside Docker group .*Yes/i),
  }, { distinctive: true }),
  rule({
    id: 'linux-suid-shell',
    title: 'A program that always runs as its owner could give a root shell',
    severity: 'critical',
    category: 'Programs',
    meaning: 'These programs are marked SUID, so they run with their owner’s rights, whoever starts them. They aren’t normally set up that way.',
    impact: 'If root owns the program, a user could use it to act as root.',
    verify: 'Check the owner with `ls -l <program>`, then look up its SUID entry on GTFOBins.',
    fix: 'Remove the mark: `chmod u-s <program>`',
    find: suidPrograms(canRunShell),
  }),
  rule({
    id: 'linux-suid-writable',
    title: 'A SUID program can be replaced',
    severity: 'critical',
    category: 'Programs',
    meaning: 'This user owns or can edit a program that runs with its owner’s rights.',
    impact: 'If another user owns it, changing it could run code with their rights.',
    verify: 'Check the owner and permissions: `ls -l <program>`',
    fix: 'Make root the owner, and let only root write to it.',
    find: linesIn(SUID, /You can write SUID file:/),
  }, { distinctive: true }),
  rule({
    id: 'linux-program-writable',
    title: 'A program that root owns can be changed',
    severity: 'high',
    category: 'Files',
    meaning: 'This user can edit programs or scripts that belong to root.',
    impact: 'If root or a scheduled job runs one, it would run the changed version.',
    verify: 'Check the permissions with `ls -l <file>`, then look for it in scheduled jobs and services.',
    fix: 'Remove write access for everyone except root.',
    find: linesIn(/^Writable root-owned executables/i, LISTED_FILE),
  }),
  rule({
    id: 'linux-job-writable',
    title: 'A scheduled job can be changed',
    severity: 'high',
    category: 'Services',
    meaning: 'This user may be able to change a scheduled job, or a file it uses.',
    impact: 'The job would run the change with its own rights, often root’s.',
    verify: 'See which user runs the job: `cat /etc/crontab` or `systemctl cat <timer>`',
    fix: 'Let only root write to the job, its script and their folders.',
    find: (scan) => [
      ...linesIn(/cron/i, /^Cron .*review candidate:/)(scan),
      ...leadsIn(JOBS, new RegExp(`${WRITABLE.source}|WILDCARD_INJECTION`))(scan),
    ],
  }, { distinctive: true }),
  rule({
    id: 'linux-job-wildcard',
    title: 'A scheduled job uses a risky “*”',
    severity: 'high',
    category: 'Services',
    meaning: 'The job passes every file name in a folder to a command. A file name that starts with “-” is read as an option.',
    impact: 'Someone who can add files to that folder may be able to make the job run their own command.',
    verify: 'See whether you can write to the folder it works in: `ls -ld <folder>`',
    fix: 'Put “./” before the “*”, or let only root write to the folder.',
    find: linesIn(/cron/i, WILDCARD_COMMAND),
  }),
  rule({
    id: 'linux-service-writable',
    title: 'A system service can be changed',
    severity: 'high',
    category: 'Services',
    meaning: 'This user can write to a service’s settings or to the program it runs.',
    impact: 'Services usually run as root, so a change would run as root when the service restarts.',
    verify: 'See what it runs and as whom: `systemctl cat <service>`',
    fix: 'Let only root write to the service file and its program.',
    find: (scan) => [
      ...leadsIn(SERVICES, WRITABLE)(scan).filter((evidence) => !JOBS.test(evidence.sectionTitle)),
      ...linesIn(/service|systemd/i, /^You can write on systemd PATH/)(scan),
    ],
  }, { distinctive: true }),
  rule({
    id: 'linux-library-path',
    title: 'The system’s library settings can be changed',
    severity: 'high',
    category: 'Files',
    meaning: 'This user can edit where Linux looks for shared code that programs load.',
    impact: 'A program started by root could load code planted there.',
    verify: 'Check the listed path’s permissions: `ls -ld <path>`',
    fix: 'Let only root write to /etc/ld.so.conf, /etc/ld.so.preload and the folders they list.',
    find: linesIn(/ld\.so/i, /You have write privileges over/),
  }, { distinctive: true }),
  rule({
    id: 'linux-capability',
    title: 'A program has part of root’s power',
    severity: 'high',
    category: 'Programs',
    meaning: 'A Linux capability gives this program one of root’s special rights, whoever runs it.',
    impact: 'Some, such as cap_setuid on a scripting language, are enough to become root.',
    verify: 'List them with `getcap <program>`, then look up the program on GTFOBins.',
    fix: 'Remove it if it isn’t needed: `setcap -r <program>`',
    // linPEAS lists files under its sub-heading about processes.
    find: linesIn(/capabilit/i, FILE_CAPABILITY, (line) => !EXPECTED_CAPABILITY.test(line.text)),
  }, { distinctive: true }),
  rule({
    id: 'linux-sudo-environment',
    title: 'Sudo keeps risky settings',
    severity: 'high',
    category: 'Users',
    meaning: 'Sudo passes on settings that control which code a program loads.',
    impact: 'With any allowed sudo command, a user may be able to load their own code as root.',
    verify: 'Look for env_keep in the output of `sudo -l`',
    fix: 'Remove LD_PRELOAD, LD_LIBRARY_PATH and similar names from env_keep.',
    find: linesIn(SUDO, /env_keep.*(?:LD_PRELOAD|LD_LIBRARY_PATH|BASH_ENV|PYTHONPATH|PERL5LIB)/),
  }, { distinctive: true }),
  rule({
    id: 'linux-sudo-script',
    title: 'Something sudo runs may be changeable',
    severity: 'high',
    category: 'Users',
    meaning: 'This user may be able to edit a script, module or folder that an allowed sudo command uses.',
    impact: 'The change would run as root the next time the command is used.',
    verify: 'Check the listed file with `ls -l <file>` and the rule with `sudo -l`',
    fix: 'Let only root write to anything that sudo can run.',
    find: linesIn(SUDO, /^Sudo .*review candidate|^Writable directory (?:processed by|near)|^Caller-writable local import|^Python loader path can be created/),
  }, { distinctive: true }),
  rule({
    id: 'linux-sudo-rules',
    title: 'This user can run commands with sudo',
    severity: 'high',
    category: 'Users',
    meaning: 'A sudo rule lets this user run the listed commands as someone else after entering their own password.',
    impact: '“(ALL) ALL” means full root access for anyone who knows this user’s password.',
    verify: 'List the rules: `sudo -l`',
    fix: 'Allow only the commands the user needs.',
    find: linesIn(SUDO, /^\s*\([^)]{1,60}\)\s+(?!.*NOPASSWD:)\S/),
  }, { distinctive: true }),
  rule({
    id: 'linux-group',
    title: 'This user is in a powerful group',
    severity: 'high',
    category: 'Users',
    meaning: 'The user belongs to a group such as sudo, docker, lxd, disk or shadow.',
    impact: 'Each of these can lead to root. For sudo and wheel, the user’s own password is usually needed.',
    verify: 'List this user’s groups: `id`',
    fix: 'Remove the user from groups they don’t need: `gpasswd -d <user> <group>`',
    find: linesIn(/^My user$/i, /^uid=[1-9]/, (line) => PRIVILEGED_GROUPS.test(line.text.replace(/^uid=\S+/, ''))),
  }, { distinctive: true }),
  rule({
    id: 'linux-doas',
    title: 'Commands can run as another user with doas',
    severity: 'high',
    category: 'Users',
    meaning: 'A doas rule lets a user run commands as someone else. Doas is a simpler version of sudo.',
    impact: '“nopass” means no password is needed.',
    verify: 'Read the rules: `cat /etc/doas.conf`',
    fix: 'Limit the rule to the commands that are needed, and remove “nopass”.',
    find: linesIn(/doas/i, /^\s*permit\s/),
  }),
  rule({
    id: 'linux-nfs',
    title: 'A shared network folder trusts root on other computers',
    severity: 'high',
    category: 'Files',
    meaning: 'An NFS share uses “no_root_squash”, so root on another computer counts as root here.',
    impact: 'Someone who can connect to the share could put a program there that runs as root.',
    verify: 'Read the share settings: `cat /etc/exports`',
    fix: 'Replace no_root_squash with root_squash.',
    find: linesIn(/./, /^\s*\/\S+\s.*\bno_root_squash\b/),
  }, { distinctive: true }),
  rule({
    id: 'linux-database-login',
    title: 'The database accepts an obvious password',
    severity: 'high',
    category: 'Passwords',
    meaning: 'linPEAS could use a database with a default login, or read its saved administrator password.',
    impact: 'The database may hold other passwords, and can sometimes run commands or read files.',
    verify: 'Try the same login: `mysql -u root -p`',
    fix: 'Set a strong password for the database’s administrator.',
    find: (scan) => [
      ...answersIn(/^.{0,4}(?:MySQL|PostgreSQL) connection (?:using|to) [^.]*/)(scan),
      ...linesIn(/mysql/i, /We can read the mysql/i)(scan),
    ],
  }, { distinctive: true }),
  rule({
    id: 'linux-passwd-hash',
    title: 'A password hash is in a file everyone can read',
    severity: 'high',
    category: 'Passwords',
    meaning: 'A protected form of a password is in /etc/passwd or a similar file. It should be in /etc/shadow.',
    impact: 'Any user can copy it and try to work out the password.',
    verify: 'Look for accounts without an “x” in the second field: `cat /etc/passwd`',
    fix: 'Move the hashes with `pwconv`, then change the password.',
    find: answersIn(/^.{0,4}Hashes inside passwd file\?/),
  }, { distinctive: true }),
  rule({
    id: 'linux-mount-password',
    title: 'A password is saved in the disk settings',
    severity: 'high',
    category: 'Passwords',
    meaning: 'The file that connects drives and network folders contains a login.',
    impact: 'The login may work on another computer or for another account.',
    verify: 'Read the file: `cat /etc/fstab`',
    fix: 'Move the login to a credentials file that only root can read, then change it.',
    find: answersIn(/^.{0,4}Credentials in fstab\/mtab\?/),
  }, { distinctive: true }),
  rule({
    id: 'linux-history',
    title: 'A password may be in the command history',
    severity: 'high',
    category: 'Passwords',
    meaning: 'The shell saves commands people type. Some look like they included a password.',
    impact: 'It may still work, possibly for a more powerful account.',
    verify: 'Open the listed file and read the commands near the match.',
    fix: 'Remove those lines from the file and change the passwords.',
    find: historyLines,
  }),
  rule({
    id: 'linux-ssh-key',
    title: 'Private SSH keys can be read',
    severity: 'high',
    category: 'Passwords',
    meaning: 'A private key works like a password for signing in to other computers. This user can read these.',
    impact: 'A key without a passphrase lets anyone who copies it sign in.',
    verify: 'See whose it is and whether it has a passphrase: `ssh-keygen -y -f <key>`',
    fix: 'Let only the owner read it (mode 600), and replace keys that others could read.',
    find: linesIn(/private SSH keys were found/i, /^\//, (line) => !INSTALLED.test(line.text) && !MENTIONS_KEYS.test(line.text)),
  }),
  rule({
    id: 'linux-known-cves',
    title: 'The system may be missing security updates',
    severity: 'medium',
    category: 'System',
    meaning: 'The installed versions match known security problems.',
    impact: 'Some could give root access. Linux distributions often fix problems without changing the version, so this can be wrong.',
    verify: 'Look up each CVE on your distribution’s security site, and compare the version it fixed.',
    fix: 'Install updates and restart.',
    find: linesIn(/^(?:CVEs Check|Kernel Exploit Registry|Sudo version|Checking (?:for|Pkexec)|Polkit Binary|Known Vulnerabilities|Runtime Vulnerabilities|Executing Linux Exploit)|\(CVE-/i,
      /^(?:Potentially )?Vulnerable to CVE-|^VULNERABLE\b|\bis vulnerable to CVE-|CVE-\d{4}-\d+.{0,200}\bcandidate\b|^CVE-\S+ \([^)]*\): (?:loaded|built into|autoloadable)|^.{0,4}CVE-\d{4}-\d+|^\[\+\] \[CVE-|Vulnerable to CVE-\S+ \.+ Yes|Yes - Vulnerable/i,
      (line) => !SAFE_WORDING.test(line.text)),
  }),
  rule({
    id: 'linux-suid-known',
    title: 'A program with past security problems runs with its owner’s rights',
    severity: 'medium',
    category: 'Programs',
    meaning: 'linPEAS knows of an old attack against this SUID program.',
    impact: 'If this version was never fixed, a user may be able to gain the owner’s rights.',
    verify: 'Check the version, then search for the text after the arrow: `<program> --version`',
    fix: 'Update the program, or remove the mark: `chmod u-s <program>`',
    find: linesIn(SUID, /--->/, (line) => !canRunShell(line) && !NORMALLY_SUID.has(programName(line.text))),
  }),
  rule({
    id: 'linux-suid-unknown',
    title: 'An unusual program runs with its owner’s rights',
    severity: 'medium',
    category: 'Programs',
    meaning: 'linPEAS doesn’t recognize these SUID or SGID programs, so they may be custom made.',
    impact: 'Custom programs are more likely to have mistakes that let a user gain the owner’s rights.',
    verify: 'See what it is and what it runs: `file <program>` and `strings <program>`',
    fix: 'Remove the mark if it isn’t needed: `chmod ug-s <program>`',
    find: linesIn(/^S[UG]ID/i, /\(Unknown S[UG]ID binary!?\)|matches a system shell/, (line) => !canRunShell(line)),
  }, { distinctive: true }),
  rule({
    id: 'linux-writable-system-file',
    title: 'Important files or folders can be changed',
    severity: 'medium',
    category: 'Files',
    meaning: 'This user owns or can write to something in a system folder.',
    impact: 'It matters if root or another user runs or trusts the file.',
    verify: 'Check the owner with `ls -ld <path>`, then find out what uses it.',
    fix: 'Give it back to root, and remove write access for others.',
    find: linesIn(WRITABLE_FILES, /^\s*\/\S/, (line) => SYSTEM_PATH.test(line.text.trim()) && !CORE_ACCOUNT_FILE.test(line.text)),
  }),
  rule({
    id: 'linux-passwords-in-files',
    title: 'Files may contain passwords',
    severity: 'medium',
    category: 'Passwords',
    meaning: 'These settings and log lines look like they hold a password or key.',
    impact: 'People often use the same password for a user account or the database.',
    verify: 'Open the file and see what the password is for.',
    fix: 'Move passwords somewhere only the program can read, and change any that were exposed.',
    find: passwordLines,
  }),
  rule({
    id: 'linux-root-files',
    title: 'Restricted root files can be read',
    severity: 'medium',
    category: 'Files',
    meaning: 'These files belong to root and are hidden from most users, but this user can read them.',
    impact: 'They may hold settings, passwords or logs that others aren’t meant to see.',
    verify: 'Open each one and look for logins or keys.',
    fix: 'Check that the group on each file should have access.',
    find: linesIn(/^Readable files belonging to root/i, LISTED_FILE, (line) => !EMPTY_FILE.test(line.text)),
  }),
  rule({
    id: 'linux-sudo-token',
    title: 'Another session’s sudo sign-in might be reused',
    severity: 'low',
    category: 'Users',
    meaning: 'Linux lets this user’s programs inspect each other, or sudo’s record of recent sign-ins can be changed.',
    impact: 'If the same user recently used sudo in another window, that approval might be reused without the password.',
    verify: 'Check the setting: `cat /proc/sys/kernel/yama/ptrace_scope` (0 is off)',
    fix: 'Set kernel.yama.ptrace_scope to 1.',
    find: linesIn(/^Checking sudo tokens/i, /ptrace protection is disabled|sudo\/ts(?:\/\S+)? is writable|sudo token file is writable/i),
  }, { distinctive: true }),
  rule({
    id: 'linux-path',
    title: 'Folders searched for programs can be changed',
    severity: 'low',
    category: 'Files',
    meaning: 'This user’s PATH includes folders they can write to. That is common for folders in their own home.',
    impact: 'It only matters if a program running as someone else uses this PATH and leaves out the full location of a command.',
    verify: 'Show the list: `echo $PATH`. Then look for SUID programs or scripts that run commands by name only.',
    fix: 'Remove “.”, /tmp and other shared folders from PATH.',
    find: linesIn(/^PATH$/i, /^[^\s:]*:|^\//, (line) => isAlert(line) || SHARED_FOLDER.test(line.text)),
  }),
  rule({
    id: 'linux-in-container',
    title: 'This is a container, not the main system',
    severity: 'low',
    category: 'System',
    meaning: 'The scan ran inside a container such as Docker, which is kept apart from the computer it runs on.',
    impact: 'Root here isn’t root on the main system. Look at the container results for ways out.',
    verify: 'Check the container sections under “All sections”.',
    fix: 'Nothing to fix. Avoid running containers as “privileged”.',
    find: answersIn(/^.{0,4}Is this a container\?/),
  }, { distinctive: true }),
  rule({
    id: 'linux-already-root',
    title: 'This scan ran as root',
    severity: 'low',
    category: 'Users',
    meaning: 'The user already had full control, so results about gaining access don’t apply.',
    impact: 'Files are listed as readable or writable because root can open everything.',
    verify: 'Check the current user: `id`',
    fix: 'To look for ways a normal user could gain access, run linPEAS as that user.',
    find: linesIn(/^(?:My user|Basic information)$/i, /^(?:User & Groups:\s*)?uid=0\(/),
  }),
];
