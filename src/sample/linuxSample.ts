/** A made-up linPEAS scan. The host, users and secrets are invented; the layout follows real output. */
const E = '\x1b[';
const red = (s: string) => `${E}1;31m${s}${E}0m`;
const alert = (s: string) => `${E}1;31;103m${s}${E}0m`;
const green = (s: string) => `${E}1;32m${s}${E}0m`;
const blue = (s: string) => `${E}1;34m${s}${E}0m`;
const HT = 'https://book.hacktricks.wiki/en/linux-hardening';
const main = (t: string) => {
  const edge = '═'.repeat(t.length + 2);
  const pad = ' '.repeat(31);
  return `${pad}${blue(`╔${edge}╗`)}\n${E}1;34m${'═'.repeat(31)}╣ ${E}1;32m${t}${E}1;34m ╠${'═'.repeat(31)}${E}0m\n${pad}${blue(`╚${edge}╝`)}`;
};
const sub = (t: string, ids: string) => `${E}1;34m╔${'═'.repeat(10)}╣ ${E}1;32m${t} ${E}1;90m(${ids})\n${E}0m`.trimEnd();
const third = (t: string, ids: string) => `${E}1;34m══╣ ${E}1;32m${t} ${E}1;90m(${ids})${E}0m`;
const link = (path: string) => `${E}1;34m╚ ${E}1;34m${E}3m${HT}/${path}${E}0m`;
const ask = (question: string, answer: string) => `${E}1;34m═╣ ${E}1;32m${question} ${E}0m${answer}`;

export const LINUX_SAMPLE_SCAN = [
  `    ${green('Do you like PEASS?')}`, '          linpeas-ng by carlospolop', ' LEGEND:', `  ${alert('RED/YELLOW')}: 95% a PE vector`, '',
  main('Basic information'),
  `${E}1;37mOS: ${E}0mLinux version 5.4.0-42-generic (buildd@demo) (gcc version 9.3.0)`,
  `${E}1;37mUser & Groups: ${E}0muid=1001(bob) gid=1001(bob) groups=1001(bob),999(docker)`,
  `${E}1;37mHostname: ${E}0mdemo-web01`,
  main('System Information'),
  sub('Operative system', 'T1082'), link('main-system-information/kernel-vulnerability-assessment.html'),
  'Linux version 5.4.0-42-generic (buildd@demo) (gcc version 9.3.0)', 'Description:\tUbuntu 20.04.1 LTS', '',
  sub('Sudo version', 'T1548.003,T1068'),
  '  /usr/bin/sudo: Sudo version 1.8.31', '    CVE-2025-32462 upstream candidate (1.8.8-1.9.17); requires a host-specific sudoers or LDAP rule.', '',
  sub('PATH', 'T1574.007'), link('linux-basics/linux-privilege-escalation/index.html#writable-path-abuses'),
  `${alert('/home/bob/bin')}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, '',
  sub('Environment', 'T1082,T1552.007'), 'HOME=/home/bob', 'PWD=/tmp', 'API_TOKEN=example-token-1234', '',
  sub('Checking for Dirty Frag (CVE-2026-43284 / CVE-2026-43500)', 'T1068'),
  green('CVE-2026-43284 (xfrm-ESP): loaded: xfrm_user but kernel 5.4.0-42-generic is outside known affected ranges'), '',
  main('Container'),
  sub('Container details', 'T1613,T1611'), ask('Is this a container? ...........', green('No')), '',
  main('Processes, Crons, Timers, Services and Sockets'),
  sub('Check for vulnerable cron jobs', 'T1053.003'), link('processes-crontab-systemd-dbus/cron-and-systemd-timers.html#enumerate-schedules'),
  third('Cron jobs list', 'T1053.003'), '17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly',
  'Cron script replacement review candidate: /etc/crontab:18 (root runs /opt/backup/backup.sh; current user can replace its directory entry in /opt/backup; verify ACLs, mount policy, and scheduler state)', '',
  sub('Services and Service Files', 'T1543.002,T1007'),
  third('Additional service files:', 'T1543.002,T1007'),
  '  Potential issue in service file: /etc/systemd/system/demo-api.service',
  `  └─ ${red('WRITABLE_EXEC: Executable target is writable: /srv/api/run.sh')}`, '  └─ RELATIVE_PATH: Could be executing some relative path',
  '  Potential issue in service file: /etc/systemd/system/networking.service', '  └─ RELATIVE_PATH: Could be executing some relative path',
  green("You can't write on systemd PATH"), '',
  main('Users Information'),
  sub('My user', 'T1033'), link('user-information/user-and-session-triage.html#enumerate-identities-and-group-based-access'),
  `uid=1001(bob) gid=1001(bob) groups=1001(bob),999${alert('(docker)')}`, '',
  sub("Checking 'sudo -l', sudoers files, and privileged Python paths", 'T1548.003'), link('linux-basics/linux-privilege-escalation/index.html#sudo-and-suid'),
  'User bob may run the following commands on demo-web01:', `    (root) NOPASSWD: ${alert('/usr/bin/find')}`, '',
  sub('Checking sudo tokens', 'T1548.003'), green('ptrace protection is enabled (1)'), '',
  main('Software Information'),
  sub('MySQL version', 'T1552.001'), ask('MySQL connection using default root/root ...........', 'No'), ask('MySQL connection using root/NOPASS .................', red('Yes')), '',
  `${E}1;34m╔══════════╣ ${E}1;32mAnalyzing SSH Files (limit 70)${E}0m`,
  '-rw-r--r-- 1 bob bob 387 Jan  4  2026 /home/bob/backup/id_ed25519', '-----BEGIN OPENSSH PRIVATE KEY-----',
  'ZXhhbXBsZSBvbmx5LCB0aGlzIGlzIG5vdCBhIHJlYWwga2V5IGF0IGFsbCEhIQ', 'bm90LWEta2V5', '-----END OPENSSH PRIVATE KEY-----',
  third('Possible private SSH keys were found!', 'T1552.004'), red('/home/bob/backup/id_ed25519'), red('/usr/lib/python3/dist-packages/demo/tests/key.pem'), '',
  main('Files with Interesting Permissions'),
  sub('SUID - Check easy privesc, exploits and write perms', 'T1548.001'), link('interesting-files-permissions/suid-sgid-and-acl-triage.html#enumerate-privileged-executables'),
  '-rwsr-xr-x 1 root root 67K Feb  7  2024 /usr/bin/passwd', `-rwsr-xr-x 1 root root 39K Mar  7  2024 /usr/bin/${red('umount  --->  BSD/Linux(08-1996)')}`,
  `-rwsr-xr-x 1 root root 5.3M Jan 27  2026 ${alert('/usr/bin/python3.8')}`, `-rwsr-xr-x 1 root root 17K Jan  3  2026 ${red('/usr/local/bin/demo-backup (Unknown SUID binary!)')}`, '',
  sub('SGID', 'T1548.001'), '-rwxr-sr-x 1 root shadow 43K Jul  8 11:51 /usr/sbin/unix_chkpwd', '',
  sub('Capabilities', 'T1548.001'), third('Processes with capability sets (non-zero CapEff/CapAmb, limit 40)', 'T1548.001'), `  CapEff: 0x000001ffffffffff=${alert('cap_chown')},${alert('cap_dac_override')}`,
  'Files with capabilities (limited to 50):', '/usr/bin/ping cap_net_raw=ep', '',
  sub('Interesting writable files owned by me or writable by everyone (not in Home) (max 200)', 'T1574.009,T1574.010'), '/opt/backup', '/run/lock', '/tmp', '',
  main('Other Interesting Files'),
  sub('Searching passwords in history files', 'T1552.001'), `/home/bob/.bash_history:mysql -u root -${red('p')}Example-Passw0rd demo`, `/home/bob/.bash_history:${red('sudo')} apt update`, '',
  sub('Searching passwords in PHP files', 'T1552.001'), `/var/www/html/config.php:$db_${red('password')} = 'Example-Passw0rd';`, '',
].join('\n');
