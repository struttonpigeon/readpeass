import { describe, expect, test } from 'vitest';
import { detectTool } from '../parser/detect';
import { allSections, parseScan } from '../parser/parse';
import { MORE_OUTPUT_MARKER } from '../parser/repair';
import { isAlert } from '../parser/types';
import { analyze } from '../rules/analyze';
import { displayText, MASK } from '../rules/mask';
import { LINUX_SAMPLE_SCAN } from '../sample/linuxSample';
import { SAMPLE_SCAN } from '../sample/sample';
import { LINUX_RULES } from './rules';

const ANSI = /\x1b\[[0-9;]*m/g;
const copied = LINUX_SAMPLE_SCAN.replace(ANSI, '');
const read = (text: string) => analyze(parseScan(text, 'linpeas'));
const idsOf = (text: string) => read(text).findings.map((f) => f.id);
const titlesOf = (text: string) => allSections(parseScan(text, 'linpeas').sections).map((s) => s.title);
const check = (title: string, ...lines: string[]) => [`╔══════════╣ ${title}`, ...lines, ''].join('\n');
const shown = (text: string) => {
  const { lines, sections } = parseScan(text, 'linpeas');
  const titles = new Map(allSections(sections).flatMap((s) => s.lines.map((l) => [l.number, s.title] as const)));
  return lines.map((line) => displayText(line, titles.get(line.number) ?? '').masked).join('\n');
};

const SUDO = "Checking 'sudo -l', sudoers files, and privileged Python paths (T1548.003)";
const SUID = 'SUID - Check easy privesc, exploits and write perms (T1548.001)';
const POSITIVE: readonly [string, string, ...string[]][] = [
  ['linux-login-guessed', "Testing 'su' as other users with shell using as passwords: null pwd", '  You can login as alice using password: x'],
  ['linux-shadow-readable', 'Interesting', '═╣ Can I read shadow files? ............. root:$6$abcdefgh$ijkl:1:0:', 'alice:$6$abcdefgh$mnop:1:0:'],
  ['linux-passwd-writable', 'Interesting', '═╣ Writable passwd file? ................ /etc/passwd is writable'],
  ['linux-sudo-nopasswd', SUDO, '    (ALL : ALL) NOPASSWD: ALL'],
  ['linux-sudo-rules', SUDO, '    (root) /usr/bin/less /var/log/syslog'],
  ['linux-sudo-environment', SUDO, '    env_reset, env_keep+=LD_PRELOAD'],
  ['linux-sudo-script', SUDO, 'Sudo writable script review candidate: /opt/x.sh (verify effective RunAs)'],
  ['linux-container-socket', 'Searching docker files (limit 70) (T1613)', 'Docker related socket (/var/run/docker.sock) is writable'],
  ['linux-container-socket', 'LXD group and root-equivalent socket access', 'Current user belongs to the lxd group (root-equivalent when LXD)'],
  ['linux-suid-shell', SUID, '-rwsr-xr-x 1 root root 5.3M Jan 27  2026 /usr/bin/python3.8'],
  ['linux-suid-shell', SUID, '-rwsr-xr-x 1 root root 31K Jan 27  2026 /usr/bin/find'],
  ['linux-suid-writable', SUID, 'You can write SUID file: /opt/x'],
  ['linux-suid-unknown', SUID, '-rwsr-xr-x 1 root root 17K Jan  3  2026 /usr/local/bin/x (Unknown SUID binary!)'],
  ['linux-suid-unknown', 'SGID (T1548.001)', '-rwxr-sr-x 1 root mail 17K Jan  3  2026 /usr/local/bin/x (Unknown SGID binary)'],
  ['linux-program-writable', 'Writable root-owned executables I can modify (max 200)', '-rwxrwxrwx 1 root root 74 Jan  1  2026 /opt/run.sh'],
  ['linux-job-writable', 'Check for vulnerable cron jobs', 'Cron PHP script review candidate: /etc/crontab:3 (root PHP runs x)'],
  ['linux-job-writable', 'System timers', 'Potential privilege escalation in timer: x.timer', '  └─ WRITABLE_FILE: Timer file is writable'],
  ['linux-job-wildcard', 'Cron jobs', '* * * * * root cd /srv && chown bob *'],
  ['linux-suid-known', SUID, '-rwsr-xr-x 1 root root 963K Jan  1  2020 /usr/sbin/exim-4.84-3  --->  Exim_4.84'],
  ['linux-service-writable', 'Services and Service Files', '  Potential issue in service file: /x.service', '  └─ WRITABLE_FILE: Service file is writable'],
  ['linux-library-path', 'Checking misconfigurations of ld.so', 'You have write privileges over /etc/ld.so.conf'],
  ['linux-capability', 'Capabilities (T1548.001)', '/usr/bin/python3.8 = cap_setuid,cap_net_bind_service+eip'],
  ['linux-group', 'My user (T1033)', 'uid=1001(bob) gid=1001(bob) groups=1001(bob),6(disk)'],
  ['linux-doas', 'Doas/OpenDoas configuration and vulnerabilities', 'permit nopass bob as root cmd /usr/bin/id'],
  ['linux-nfs', 'NFS writable export identity mapping (passive review)', '/srv/share *(rw,sync,no_root_squash)'],
  ['linux-database-login', 'MySQL version', '═╣ MySQL connection using root/NOPASS ................. Yes'],
  ['linux-passwd-hash', 'Interesting', '═╣ Hashes inside passwd file? ........... alice:$1$abcdefgh$x:1001:'],
  ['linux-mount-password', 'Interesting', '═╣ Credentials in fstab/mtab? ........... //srv/x /mnt cifs username=a,password=b'],
  ['linux-history', 'Searching passwords in history files', '/home/bob/.bash_history:sshpass -p x ssh a@b'],
  ['linux-ssh-key', 'Possible private SSH keys were found!', '/home/bob/old_backup'],
  ['linux-known-cves', 'CVEs Check', 'Vulnerable to CVE-2021-4034'],
  ['linux-known-cves', 'Checking Pkexec and Polkit', 'CVE-2021-4034 candidate: root-owned SUID pkexec with older upstream version'],
  ['linux-known-cves', 'Checking for Dirty Frag (CVE-2026-43284 / CVE-2026-43500)', 'CVE-2026-43284 (xfrm-ESP): loaded: xfrm_user'],
  ['linux-writable-system-file', 'Interesting writable files owned by me or writable by everyone (not in Home) (max 200)', '/etc/update-motd.d/00-header'],
  ['linux-passwords-in-files', 'Searching passwords in PHP files', "/var/www/html/config.php:$password = 'Sup3rS3cret';"],
  ['linux-root-files', 'Readable files belonging to root and readable by me but not world readable', '-rw-r----- 1 root adm 2110 Dec 24 17:28 /var/log/x.log'],
  ['linux-sudo-token', 'Checking sudo tokens', 'ptrace protection is disabled (0), so sudo tokens could be abused'],
  ['linux-path', 'PATH (T1574.007)', '/usr/bin:.:/bin'],
  ['linux-in-container', 'Container details', '═╣ Is this a container? ........... docker'],
  ['linux-already-root', 'My user', 'uid=0(root) gid=0(root) groups=0(root)'],
];
const NEGATIVE: readonly [string, ...string[]][] = [
  ['Interesting', '═╣ Can I read shadow files? ............. No', '═╣ Writable passwd file? ................ No', '═╣ Hashes inside passwd file? ........... No'],
  [SUDO, 'No cached sudo token (sudo -n -l)', 'Sudo writable script review incomplete'],
  [SUID, '-rwsr-xr-x 1 root root 67K Feb  7  2024 /usr/bin/passwd', '-rwsr-xr-x 1 root root 67K Feb  7  2024 /usr/bin/su', '-rwsr-xr-x 1 root root 55K Feb  7  2024 /usr/bin/mount  --->  Apple_Mac_OSX'],
  ['Capabilities', '/usr/bin/ping cap_net_raw=ep', '/usr/bin/newuidmap cap_setuid=ep'],
  ['My user', 'uid=1001(bob) gid=1001(bob) groups=1001(bob),100(users)'],
  ['Checking for Copy Fail (CVE-2026-31431)', 'NOT VULNERABLE: AF_ALG/authencesn is not reachable from this context'],
  ['Checking for Dirty Frag (CVE-2026-43284)', 'CVE-2026-43284 (xfrm-ESP): loaded: xfrm_user but kernel 7.3.7 is outside known affected ranges'],
  ['Needrestart interpreter-scanner LPE (CVE-2024-48990)', 'needrestart 3.11 is not vulnerable to CVE-2024-48990 according to the known vendor'],
  ['Sudo version', '  /usr/bin/sudo: Sudo version 1.9.17p2', '    No CVE-2025-32462/32463 upstream candidate by version.'],
  ['Services and Service Files', '  Potential issue in service file: /x.service', '  └─ RELATIVE_PATH: Could be executing some relative path', "You can't write on systemd PATH"],
  ['Checking sudo tokens', 'ptrace protection is enabled (1)'],
  ['PATH', '/usr/local/sbin:/usr/bin:/sbin'],
  ['Possible private SSH keys were found!', '/usr/lib/python3/dist-packages/x/key.pem', '/home/bob/linpeas.sh'],
  ['Searching passwords in history files', '/home/bob/.bash_history:sudo apt update', '/usr/lib/python3/history.py:password = x'],
  ['Searching passwords inside logs (limit 70)', '/var/log/dpkg.log:2026-01-01 status installed base-passwd:amd64 3.6'],
  ['MySQL version', '═╣ MySQL connection using root/toor ................... No'],
  ['Container details', '═╣ Is this a container? ........... No'],
  ['Interesting writable files owned by me or writable by everyone (not in Home) (max 200)', '/tmp', '/run/lock'],
];

describe('Linux rules', () => {
  test.each(POSITIVE)('%s is reported in "%s"', (id, title, ...lines) => expect(idsOf(check(title, ...lines))).toEqual([id]));
  test('every rule has an example', () => {
    expect(new Set(POSITIVE.map(([id]) => id))).toEqual(new Set(LINUX_RULES.map((r) => r.id)));
  });
  test.each(NEGATIVE)('nothing is reported in "%s"', (title, ...lines) => expect(idsOf(check(title, ...lines))).toEqual([]));
});

describe('reading linPEAS output', () => {
  const report = read(LINUX_SAMPLE_SCAN);
  test('reads the host, the three heading levels and the colours', () => {
    expect(report.scan.host).toEqual({ name: 'demo-web01', os: 'Ubuntu 20.04.1 LTS', user: 'bob' });
    const services = allSections(report.scan.sections).find((s) => s.title === 'Services and Service Files')!;
    expect(services.children.map((s) => s.title)).toEqual(['Additional service files:']);
    expect(allSections(report.scan.sections).flatMap((s) => s.lines).filter(isAlert).length).toBeGreaterThan(3);
  });
  test('puts the most direct findings first', () => {
    expect(report.findings.slice(0, 2).map((f) => f.id)).toEqual(['linux-sudo-nopasswd', 'linux-suid-shell']);
    expect(report.findings.find((f) => f.id === 'linux-ssh-key')!.evidence).toHaveLength(1);
  });
  test('names the service with its problem', () => {
    const lines = report.findings.find((f) => f.id === 'linux-service-writable')!.evidence[0]!.lines.map((l) => l.text);
    expect(lines).toEqual(['  Potential issue in service file: /etc/systemd/system/demo-api.service', '  └─ WRITABLE_EXEC: Executable target is writable: /srv/api/run.sh']);
  });
  test('counts what it leaves out', () => {
    expect(report.omitted.redLines).toBeGreaterThan(0);
    expect(report.omitted.passwordLines).toBe(1);
  });
  test('lists unexplained strong warnings for review, but not normal root processes', () => {
    const scan = check('Something new', '\x1b[1;31;103m/odd/thing\x1b[0m') + check('Processes with capability sets (x)', '  CapEff: \x1b[1;31;103mcap_chown\x1b[0m');
    expect(read(scan).review.map((g) => g.sectionTitle)).toEqual(['Something new']);
  });
  test('does not take true-colour numbers for colours', () => {
    const line = parseScan(`${check('X', 'a')}\x1b[38;2;31;103;31mart\x1b[0m`, 'linpeas').lines.at(-1)!;
    expect(line.segments[0]).toEqual({ text: 'art', color: null });
  });
  test('ignores commands run after the scan, and reads added output separately', () => {
    const mysql = check('MySQL version', 'x');
    expect(idsOf(`${mysql}bob@demo:~$ cat notes\n/etc/passwd is writable`)).toEqual([]);
    expect(idsOf(`${mysql}${MORE_OUTPUT_MARKER}\n${check('My user', 'uid=1(a) groups=6(disk)')}`)).toEqual(['linux-group']);
  });
});

const boxes = (map: Record<string, string>) => copied.replace(/[═╔╣╚╠╗╝└─]/g, (c) => map[c] ?? map['═']!);
const wrapAt = (text: string, width: number) => text.split('\n').flatMap((l) => l.match(new RegExp(`.{1,${width}}`, 'g')) ?? ['']).map((l) => l.trimEnd()).join('\n');

describe('damaged linPEAS pastes', () => {
  const titles = titlesOf(copied);
  const ids = idsOf(copied).toSorted();
  test('finds the same issues without colour', () => expect(ids).toEqual(idsOf(LINUX_SAMPLE_SCAN).toSorted()));
  test.each([
    ['question marks', boxes({ '═': '?' })],
    ['replacement characters', boxes({ '═': '\uFFFD' })],
    ['UTF-8 read as Windows-1252', new TextDecoder('windows-1252').decode(new TextEncoder().encode(copied))],
    ['wrapping at 100 columns', wrapAt(copied, 100)],
    ['wrapping at 120 columns', wrapAt(copied, 120)],
    ['doubled line breaks', copied.replaceAll('\n', '\n\n')],
    ['lost escape characters', LINUX_SAMPLE_SCAN.replaceAll('\x1b', '')],
    ['a prompt before and after', `bob@demo:/tmp$ ./linpeas.sh\n${copied}\nbob@demo:/tmp$ `],
  ])('survives %s', (_name, text) => {
    expect(titlesOf(text)).toEqual(titles);
    expect(idsOf(text).toSorted()).toEqual(ids);
  });
});

describe('secrets in linPEAS output', () => {
  test('hides every secret in the example', () => {
    const text = shown(LINUX_SAMPLE_SCAN);
    ['Example-Passw0rd', 'example-token-1234', 'ZXhhbXBsZSBvbmx5', 'bm90LWEta2V5'].forEach((secret) => expect(text).not.toContain(secret));
    ['/usr/bin/find', 'PWD=/tmp', '/home/bob/backup/id_ed25519'].forEach((plain) => expect(text).toContain(plain));
  });
  test.each([
    ['X', '═╣ Can I read shadow files? ............. root:$6$hunter2saltsalt$hunter2:1:0:'],
    ['Searching passwords in history cmd', 'su bob hunter2'],
    ['Clipboard and Highlighted Text', 'hunter2'],
    ['Checking all env variables in /proc/*/environ removing duplicates', 'DB_PASS=hunter2'],
    ['Analyzing Redis Files (limit 70)', 'requirepass hunter2'],
    ['Analyzing Ldap Files (limit 70)', 'bindpw "hunter2"'],
    ['X', 'mysqldump -u root -phunter2 demo'],
    ['X', 'echo hunter2 | sudo -S id'],
    ['X', '  You can login as alice using password: hunter2'],
    ['X', '-----BEGIN RSA PRIVATE KEY-----', 'hunter2short', '-----END RSA PRIVATE KEY-----'],
  ])('hides secrets in "%s": %s', (title, ...lines) => {
    expect(shown(check(title, ...lines))).not.toContain('hunter2');
    expect(shown(check(title, ...lines))).toContain(MASK);
  });
  test('a cut-off key does not hide the sections after it', () => {
    const text = check('X', '-----BEGIN RSA PRIVATE KEY-----', 'abc') + check('My user', 'uid=1(bob)');
    expect(shown(text)).toContain('uid=1(bob)');
  });
});

test('tells the two tools apart', () => {
  expect(detectTool(LINUX_SAMPLE_SCAN)).toBe('linpeas');
  expect(detectTool(SAMPLE_SCAN)).toBe('winpeas');
  expect(detectTool('hello')).toBeNull();
});

test('stays fast on long hostile lines', () => {
  const units = ['/', 'mysql ', 'echo ', 'password ', ': ', '(', 'cap_setuid', '$6$', '└─ ', '-rwsr-xr-x ', 'A', '. '];
  const lines = units.map((unit) => unit.repeat(20_000 / unit.length));
  const text = LINUX_RULES.length > 0 ? titlesOf(copied).map((title) => check(title, ...lines)).join('') : '';
  const started = performance.now();
  read(text);
  shown(check('X', ...lines));
  expect(performance.now() - started).toBeLessThan(5000);
});
