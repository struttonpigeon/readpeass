import { describe, expect, test } from 'vitest';
import { detectTool } from '../parser/detect';
import { allSections, parseScan } from '../parser/parse';
import { MORE_OUTPUT_MARKER } from '../parser/repair';
import type { Tool } from '../parser/types';
import { analyze } from '../rules/analyze';
import { displayText } from '../rules/mask';
import { LINUX_SAMPLE_SCAN } from '../sample/linuxSample';
import { SAMPLE_SCAN } from '../sample/sample';
import { loadText } from '../ui/loadReport';

const S = 'zzS3cr3t';
const alert = (text: string) => `\x1b[1;31;103m${text}\x1b[0m`;
const check = (title: string, ...lines: string[]) => [`╔══════════╣ ${title}`, ...lines, ''].join('\n');
const read = (text: string) => analyze(parseScan(text, 'linpeas'));
const idsOf = (text: string) => read(text).findings.map((f) => f.id);
const reviewOf = (text: string) => read(text).review.flatMap((g) => g.lines.map((l) => l.text));
const shown = (text: string, tool: Tool = 'linpeas') => {
  const { lines, sections } = parseScan(text, tool);
  const titles = new Map(allSections(sections).flatMap((s) => s.lines.map((l) => [l.number, s.title] as const)));
  return lines.map((line) => displayText(line, titles.get(line.number) ?? '').masked).join('\n');
};
const SUDO = "Checking 'sudo -l', sudoers files, and privileged Python paths";
const SUID = 'SUID - Check easy privesc, exploits and write perms';
const WRITABLE = 'Interesting writable files owned by me or writable by everyone (not in Home) (max 200)';
const HISTORY = 'Searching passwords in history files';

describe('findings that must not be missed', () => {
  const capability = (line: string) => `${check('Capabilities')}══╣ Processes with capability sets (non-zero CapEff/CapAmb, limit 40) (T1548.001)\n  CapEff: ${alert('cap_chown')}\n\nFiles with capabilities (limited to 50):\n${line}\n`;
  test.each(['/usr/bin/python3.8 cap_setuid=ep', '/usr/bin/perl = cap_setuid+ep', alert('/usr/bin/python3.8 cap_setuid=ep')])(
    'a capability under linPEAS’s own sub-heading: %s', (line) => expect(idsOf(capability(line))).toEqual(['linux-capability']));
  test.each([
    ['linux-suid-shell', SUID, '-rwsr-xr-x 1 root root 1.6M Jan  1  2020 /usr/bin/screen-4.5.0'],
    ['linux-suid-shell', SUID, '-rwsr-xr-x 1 root root 1.6M Jan  1  2020 /usr/bin/screen-4.5.0  --->  GNU_Screen_4.5.0'],
    ['linux-suid-known', SUID, '-rwsr-xr-x 1 root root 963K Jan  1  2020 /usr/sbin/exim-4.84-3  --->  Exim_4.84'],
    ['linux-sudo-nopasswd', SUDO, 'bob ALL=(ALL) NOPASSWD: ALL'],
    ['linux-passwd-writable', WRITABLE, '/etc/shadow'],
    ['linux-passwd-writable', WRITABLE, '/etc/sudoers.d/custom'],
    ['linux-passwd-writable', 'Interesting', 'You have write privileges over /etc/shadow'],
    ['linux-job-wildcard', 'Cron jobs', '*/5 * * * * root cd /opt/files && tar czf /tmp/b.tgz *'],
    ['linux-path', 'PATH', `${alert('/opt/tools')}:/usr/bin`],
  ])('%s in "%s": %s', (id, title, line) => expect(idsOf(check(title, line))).toEqual([id]));
  test('ordinary notes about old mount and su problems are not findings', () => {
    expect(idsOf(check(SUID, '-rwsr-xr-x 1 root root 55K Jan  1  2020 /usr/bin/mount  --->  Apple_Mac_OSX', '-rwsr-xr-x 1 root root 55K Jan  1  2020 /usr/bin/pkexec  --->  Linux4.10'))).toEqual([]);
  });
  test('results after text that looks like a prompt are kept', () => {
    const text = check('Backup files', 'root@kali:~# id', alert('/odd/critical')) + check('My user', 'uid=1(a)');
    expect(reviewOf(text)).toEqual(['/odd/critical']);
  });
  test('strong warnings printed as notes are listed', () => {
    expect(reviewOf(check('X', `╚ ${alert('strange')}`))).toEqual(['╚ strange']);
  });
  test('programs that need their capabilities are not listed', () => {
    expect(reviewOf(check('Capabilities', alert('/usr/bin/dumpcap cap_net_admin,cap_net_raw=eip')))).toEqual([]);
  });
  test('strong warnings left out are not described as plain red', () => {
    const { omitted } = read(check('Processes with capability sets', `  CapEff: ${alert('cap_chown')}`));
    expect(omitted.redLines).toBe(0);
    expect(omitted.alertLines).toBe(1);
  });
});

describe('secrets that must stay hidden', () => {
  test.each([
    ["define( 'DB_PASSWORD', 'zzS3cr3t' );"], ["/var/www/wp-config.php:define('AUTH_KEY', 'zzS3cr3t');"],
    ["$c = mysqli_connect('localhost','root','zzS3cr3t');"], ["new mysqli('localhost', 'root', 'zzS3cr3t', 'db')"],
    ['  psk="zzS3cr3t"'], ['psk=zzS3cr3t'], ['localhost:5432:appdb:appuser:zzS3cr3t'], ['/home/b/.pgpass:db:*:app:u:zzS3cr3t'],
    ['admin:{SHA}zzS3cr3tzzS3cr3t='], ['https://zzS3cr3tzz:x-oauth-basic@github.com/a'], ['redis://:zzS3cr3t@host'],
    ['curl -H "Authorization: Bearer zzS3cr3t"'], ["mysql -uroot -p'zzS3cr3t'"], ["sshpass -p'zzS3cr3t' ssh a@b"], ['sshpass -p zzS3cr3t ssh a@b'],
    ['su - root <<< zzS3cr3t'], ['openssl passwd -1 zzS3cr3t'], ["printf 'zzS3cr3t\\n' | sudo -S id"], ['sqlplus scott/zzS3cr3t@db'],
    ['SMTP PASSWD: zzS3cr3t'], ['X=NOPASSWD: DB_PASSWORD=zzS3cr3t'], ['SSH_PRIV=-----BEGIN OPENSSH PRIVATE KEY-----\\nzzS3cr3t\\n-----END'],
    ['tool --password zzS3cr3t'], ['/home/bob/.bash_history:zzS3cr3t'],
  ])('%s', (line) => expect(shown(check('X', line))).not.toContain(S));
  test.each([['ghp_abcdefghijklmnop1234'], ['glpat-abcdefghij1234567890'], ['AKIAABCDEFGHIJKLMNOP'], ['xoxb-1234567890-abcdefgh']])(
    'token %s', (token) => expect(shown(check('X', `remote https://${token}@github.com/a`, `value ${token} end`))).not.toContain(token));
  test.each(['GH_PAT=zzS3cr3t', 'DB_AUTH=zzS3cr3t'])('variable %s', (line) => expect(shown(check('Environment (T1082)', line))).not.toContain(S));
  test.each(['bob:abJnggxhB/yWI:1001:', '*2470C0C06DEE42FD1618BBB99005ADCA2EC9D1E1'])('hash %s', (line) => {
    expect(shown(check('X', line))).not.toMatch(/abJnggxhB|2470C0C0/);
  });
  test.each([
    ['PuTTY private lines', ['Private-Lines: 2', S, S, 'Private-MAC: x']],
    ['a key whose start is cut off', ['b'.repeat(70), S, '-----END RSA PRIVATE KEY-----']],
    ['a very long key', ['-----BEGIN RSA PRIVATE KEY-----', ...Array.from({ length: 400 }, () => S), '-----END RSA PRIVATE KEY-----']],
    ['an encrypted key', ['-----BEGIN RSA PRIVATE KEY-----', 'Proc-Type: 4,ENCRYPTED', 'DEK-Info: AES-128-CBC,AA', '', S, '-----END RSA PRIVATE KEY-----']],
  ])('%s', (_name, lines) => expect(shown(check('X', ...lines))).not.toContain(S));
  test.each([
    ['history commands', check('Searching passwords in history cmd', 'bob@h:~$ su', S)],
    ['the environment', check('Environment', 'bob@h:~$ su', `DB_PASS=${S}`)],
    ['the clipboard', check('Clipboard and Highlighted Text', 'Searching docker files (limit 70)', S)],
  ])('text inside %s cannot switch hiding off', (_name, text) => expect(shown(text + check('My user', 'uid=1(a)'))).not.toContain(S));
  test('history stays hidden even if read as winPEAS', () => {
    expect(shown(`/home/bob/.bash_history:${S}`, 'winpeas')).not.toContain(S);
  });
});

describe('useful text that must stay visible', () => {
  test.each([
    [SUDO, '    (root) /bin/mkdir -p /opt/scripts'], [SUDO, '    (root) /usr/bin/passwd bob'], [SUDO, '    (root) NOPASSWD: /usr/bin/vim'],
    ['Cron jobs', '* * * * * root cp -p /home/bob/x /opt'], ['Cron jobs', '* * * * * root /opt/run.sh -p 8080'],
    [WRITABLE, '/opt/application/releases/current/storage/framework/scripts/maintenance/run'],
  ])('in "%s": %s', (title, line) => expect(shown(check(title, line))).toContain(line));
  test.each(['linpeas', 'winpeas'] as const)('after code that only mentions a key (%s)', (tool) => {
    expect(shown(check('X', 'if "-----BEGIN PRIVATE KEY-----" in s:', '/etc/passwd is writable'), tool)).toContain('/etc/passwd is writable');
  });
});

describe('telling the tools apart', () => {
  test('recognises a single pasted section', () => {
    expect(detectTool(check(HISTORY, `/home/bob/.bash_history:${S}`))).toBe('linpeas');
    expect(detectTool(check(SUDO, '    (root) NOPASSWD: ALL'))).toBe('linpeas');
    expect(detectTool(check('Looking for AutoLogon credentials', '    DefaultUserName : bob'))).toBe('winpeas');
  });
  test('asks for scans from both tools to be opened separately', () => {
    expect(() => loadText(`${SAMPLE_SCAN}\n${MORE_OUTPUT_MARKER}\n${LINUX_SAMPLE_SCAN}`, 'x', 'winpeas')).toThrow(/separately/);
  });
});

test.each([
  ['a long program name', check(SUID, `-rwsr-xr-x 1 root root 1K Jan  1  2020 /${'1'.repeat(200_000)}a`)],
  ['repeated addresses', check(HISTORY, `/home/bob/.bash_history:${'://a:'.repeat(32_000)}`)],
  ['many problems for one service', check('Services and Service Files', '  Potential issue in service: x', ...Array.from({ length: 60_000 }, (_, i) => `  └─ WRITABLE_FILE: ${i}`))],
  ['repeated CVE names', check('CVEs Check', 'CVE-2021-1111 '.repeat(14_000))],
  ['repeated key words', check('X', 'define('.repeat(20_000), "mysqli_connect('a',".repeat(8000), 'a:1:'.repeat(30_000), 'Authorization'.repeat(12_000))],
])('stays fast with %s', (_name, text) => {
  const started = performance.now();
  read(text);
  shown(text);
  expect(performance.now() - started).toBeLessThan(3000);
});
