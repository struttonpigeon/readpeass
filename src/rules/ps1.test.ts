import { describe, expect, test, vi } from 'vitest';
import { allSections, parseScan } from '../parser/parse';
import { MORE_OUTPUT_MARKER } from '../parser/repair';
import { analyze } from './analyze';
import { displayText, MASK, maskSecrets } from './mask';
import { PS1_FINDERS, ps1Rules } from './ps1';

const section = (title: string, ...lines: string[]) => ['', `=========|| ${title}`, ...lines].join('\n');
const WHOAMI = section('Check Token access here: https://book.hacktricks.wiki/tokens',
  'User Name       SID', '=============== ====', 'demo-pc\\bob     S-1-5-21-1-2-3-1001',
  'BUILTIN\\Administrators   Alias   S-1-5-32-544 Group used for deny only',
  'BUILTIN\\Backup Operators   Alias   S-1-5-32-551 Mandatory group, Enabled group',
  'SeImpersonatePrivilege        Impersonate a client after authentication Enabled',
  'SeShutdownPrivilege           Shut down the system                      Disabled');
const SEARCH = 'Looking through each drive, searching for *.xml *.txt';

/** A made-up scan in winPEAS.ps1's wording, with one example of everything it can report. */
const SCAN = [
  '====================================||SYSTEM INFORMATION ||====================================',
  'Host Name:                     DEMO-PC', 'OS Name:                       Microsoft Windows 11 Pro',
  section('WDigest Check', 'Value 1 found. Plain-text Passwords may be stored in LSASS'),
  section('LSA Protection Check', 'RunAsPPL: 0. LSA Protection Disabled. Try mimikatz.'),
  section('Additonal Winlogon Credentials Check', 'DEMO', 'alice', 'hunter2'),
  section('UAC Settings', 'EnableLUA value not equal to 1'),
  section('Always Install Elevated Check', 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer).AlwaysInstallElevated = 1',
    'HKCU:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer).AlwaysInstallElevated = 1'),
  section('WSUS check for http and UseWAServer = 1, if true, might be vulnerable to exploit', 'WUServer : http://wsus.demo', '1'),
  section('Checking user permissions on running processes', "Identity BUILTIN\\Administrators has 'FullControl' perms for C:\\Windows\\explorer.exe",
    'demo-pc\\bob has ownership of D:\\Games\\game.exe', "Identity BUILTIN\\Users has 'FullControl' perms for D:\\Games\\game.exe",
    "Identity DEMO-PC\\bob has 'FullControl' perms for C:\\Users\\bob\\AppData\\Local\\app.exe"),
  section('SERVICE path vulnerable check', 'DemoSvc found with permissions issue:', "Identity Everyone has 'Modify' perms for C:\\Demo\\svc.exe"),
  section('Checking for Unquoted Service Paths', 'Unquoted Service Path found!', 'Name: Spaced', 'PathName: C:\\Demo Tools\\a.exe -x',
    'Unquoted Service Path found!', 'Name: Fine', 'PathName: C:\\Demo\\b.exe -log C:\\My Logs'),
  section('Checking Service Registry Permissions', "Identity BUILTIN\\Administrators BUILTIN\\Administrators has 'FullControl' perms for hklm:\\System\\CurrentControlSet\\services\\A",
    "Identity BUILTIN\\Users has 'FullControl' perms for hklm:\\System\\CurrentControlSet\\services\\B"),
  section('Testing access to c:\\windows\\system32\\tasks', "Identity NT AUTHORITY\\Authenticated Users has 'Write' perms for C:\\Demo\\task.exe"),
  section('STARTUP APPS Registry Check', "Identity BUILTIN\\Users has 'FullControl' perms for C:\\Demo\\tray.exe"),
  section('Checking for WiFi passwords', '    SSID name              : "DemoWifi"', '    Key Content            : hunter2'),
  section('SMB SHARES', 'BUILTIN\\Administrators has Full to C$', 'NT AUTHORITY\\INTERACTIVE has Full to IPC$', 'Everyone has Full to Public'),
  section('USER DIRECTORY ACCESS CHECK', 'Read Access to C:\\Users\\bob', 'Read Access to C:\\Users\\Public', 'Read Access to C:\\Users\\alice'),
  WHOAMI,
  section('Cloud Credentials Check', '.aws\\credentials found!'),
  section('PowerShell History (Password Search Only)', '=|| PowerShell Console History', 'net user bob /add password hunter2'),
  section('ENVIRONMENT VARIABLES', 'API_TOKEN                      hunter2', 'OS                             Windows_NT'),
  section('Unattended Files Check', 'C:\\Windows\\Panther\\Unattend.xml found.'),
  section('SAM / SYSTEM Backup Checks', 'C:\\Windows\\System32\\config\\SAM Found!', 'C:\\Windows\\repair\\SAM Found!'),
  section(SEARCH,
    'Possible Password found: Simple Passwords1', 'C:\\Users\\bob\\AppData\\Local\\app.log', 'Simple Passwords1 triggered', '  tests passed: 14  bypass: on',
    'Possible Password found: IPs', 'C:\\Users\\bob\\ip.txt', 'IPs triggered', '10.0.0.1',
    'Possible Password found: AWS Client ID', 'C:\\Users\\bob\\game.log', 'AWS Client ID triggered', 'A3TXQWERTYUIOPASDFGH',
    'Possible Password found: Simple Passwords1', 'C:\\ProgramData\\app.ini', 'Simple Passwords1 triggered', 'password=hunter2',
    'Possible Password found: Simple Passwords1', 'C:\\Users\\bob\\notes.txt', 'Simple Passwords1 triggered', 'my password: hunter2', '======== || Not a heading', 'C:\\Temp> hunter2',
    "C:\\Users\\bob\\passwords.txt contains the word 'pass'", "C:\\Users\\bob\\user.txt contains the word 'user' -excluding the 'users' directory"),
  section('Registry Password Check', 'Possible Password Found: HKEY_LOCAL_MACHINE\\SOFTWARE\\Demo\\DefaultPassword hunter2', 'Key: Simple Passwords1'),
].join('\n');

const report = analyze(parseScan(SCAN));
const linesFor = (id: string) => report.findings.find((f) => f.id === id)?.evidence.map((e) => e.lines.map((l) => l.text)) ?? [];

describe('winPEAS.ps1 scans', () => {
  test('reports every issue the PowerShell version can show', () => {
    expect(new Set(report.findings.map((f) => f.id))).toEqual(new Set([...Object.keys(PS1_FINDERS), ...ps1Rules.map((r) => r.id)]));
  });
  test('reads the host and groups the headings', () => {
    expect(report.scan.host).toEqual({ name: 'DEMO-PC', os: 'Microsoft Windows 11 Pro', user: 'demo-pc\\bob' });
    expect(report.scan.sections.map((s) => s.title)).toEqual(['System', 'Programs and services', 'Network', 'Users', 'Saved passwords', 'File and registry search']
      .filter((title) => report.scan.sections.some((s) => s.title === title)));
  });
  test('leaves out access that only administrators or the file’s owner have', () => {
    expect(linesFor('writable-executable')).toEqual([['demo-pc\\bob has ownership of D:\\Games\\game.exe', "Identity BUILTIN\\Users has 'FullControl' perms for D:\\Games\\game.exe"]]);
    expect(linesFor('service-registry')).toHaveLength(1);
    expect(report.omitted.administratorAccess).toBe(2);
  });
  test('names the service with its permission', () => {
    expect(linesFor('service-binary')[0]).toEqual(['DemoSvc found with permissions issue:', "Identity Everyone has 'Modify' perms for C:\\Demo\\svc.exe"]);
  });
  test('ignores unquoted paths without a space before the program name', () => {
    expect(linesFor('unquoted-service-path').map((l) => l[0])).toEqual(['Name: Spaced']);
  });
  test('skips a person’s own and shared folders', () => {
    expect(linesFor('other-user-folders')).toEqual([['Read Access to C:\\Users\\alice']]);
  });
  test('ranks likely passwords in people’s files first and leaves out weak matches', () => {
    expect(linesFor('passwords-in-files').map((l) => l[0])).toEqual(['C:\\Users\\bob\\notes.txt', 'C:\\ProgramData\\app.ini']);
    expect(report.omitted.unlikelyFiles).toBe(3);
  });
  test('does not read file contents as headings or prompts', () => {
    const titles = allSections(report.scan.sections).map((s) => s.title);
    expect(titles.slice(-2)).toEqual([SEARCH, 'Registry Password Check']);
    expect(allSections(report.scan.sections).at(-2)!.lines.some((l) => l.text.startsWith('C:\\Users\\bob\\user.txt'))).toBe(true);
  });
  test('hides every secret, wherever the scan prints it', () => {
    const shown = allSections(report.scan.sections).flatMap((s) => s.lines.map((l) => maskSecrets(l.text, s.title)));
    expect(shown.filter((text) => text.includes('hunter2'))).toEqual([]);
    expect(shown).toContain(`API_TOKEN                      ${MASK}`);
    expect(shown).toContain('C:\\Users\\bob\\notes.txt');
  });
  test('needs all three sign-in values before reporting a password', () => {
    const text = section('Additonal Winlogon Credentials Check', 'DEMO', 'alice') + WHOAMI;
    expect(analyze(parseScan(text)).findings.map((f) => f.id)).not.toContain('possible-autologon-password');
  });
  test('ignores colour codes that a searched file happens to contain', () => {
    expect(parseScan(`${SCAN}\nlog [31mred[0m text`).hasColor).toBe(false);
  });
});

const hits = (pattern: string, content: string) =>
  section(SEARCH, `Possible Password found: ${pattern}`, 'C:\\Users\\bob\\n.txt', `${pattern} triggered`, `> ${content}`);
const idsOf = (text: string) => analyze(parseScan(text)).findings.map((f) => f.id);
const reviewOf = (text: string) => analyze(parseScan(text)).review.flatMap((g) => g.lines.map((l) => l.text));
/** Everything the page would show for a scan before "Show secrets" is pressed. */
const shownText = (text: string) => {
  const { lines, sections } = parseScan(text);
  const titles = new Map(allSections(sections).flatMap((s) => s.lines.map((l) => [l.number, s.title] as const)));
  return lines.map((line) => displayText(line, titles.get(line.number) ?? '').masked).join('\n');
};

describe('secrets in winPEAS.ps1 output', () => {
  test.each([
    ['a PuTTY proxy password', section('Putty Stored Credentials Check', 'Key: prod', 'ProxyPassword :', 'hunter2')],
    ['a database address', section('ENVIRONMENT VARIABLES', 'DATABASE_URL    postgres://app:hunter2@db/x')],
    ['a connection string', section('ENVIRONMENT VARIABLES', 'CONNSTR    Server=db;Password=hunter2')],
    ['a password in another variable', section('ENVIRONMENT VARIABLES', 'SETTINGS    Server=db;Password=hunter2')],
    ['a wrapped variable', section('ENVIRONMENT VARIABLES', 'API_TOKEN     abcdef', '              hunter2')],
    ['history with redirected output', section('PowerShell History (Password Search Only)', 'C:\\tools\\db.exe -phunter2 > out.log')],
    ['history that looks like a path', section('PowerShell History (Password Search Only)', 'C:\\tools\\mysql.exe -u root -phunter2 db')],
    ['a clipboard with a prompt', section('ClipBoard text found:', 'PS C:\\> notes', 'hunter2')],
    ['a clipboard with a heading', section('ClipBoard text found:', '=========|| WDigest Check', 'Value 1 found', 'hunter2')],
    ['a sign-in password starting with =', section('Additonal Winlogon Credentials Check', 'CORP', 'alice', '=hunter2')],
    ['a registry search value', section('Registry Password Check', 'Possible Password Found: HKEY_CURRENT_USER\\Demo\\Pass hunter2')],
    ['a tag cut at the display limit', `${'x '.repeat(985)}<Password>hunter2SuperSecretLongPassword</Password>`],
    ['a web address cut at the display limit', `${'x '.repeat(990)}//bob:hunter2SuperSecretLongPassword@host`],
  ])('hides %s', (_name, text) => {
    expect(text).toContain('hunter2');
    expect(shownText(text)).not.toContain('hunter2');
  });
  test('keeps harmless variables and labels readable', () => {
    const shown = shownText(section('ENVIRONMENT VARIABLES', 'Path     C:\\Windows', '         C:\\Tools') + section('Putty Stored Credentials Check', 'Key: prod', 'HostName :', 'x'));
    ['C:\\Windows', 'C:\\Tools', 'Key: prod', 'HostName :'].forEach((text) => expect(shown).toContain(text));
  });
  test('clipboard text cannot create findings', () => {
    expect(idsOf(section('ClipBoard text found:', '=========|| WDigest Check', 'Value 1 found'))).toEqual([]);
  });
});

describe('results that must not be lost', () => {
  test.each(['DB_PASS=Sup3rS3cret!', 'pass: Sup3rS3cret!', 'db_password_prod = Sup3rS3cret!', 'password=$uper3cret', 'password=TrueBlue2024!',
    'password=Nonesuch99', 'password=(Kx9!aa', '<add key="Password" value="Sup3rS3cret"/>', '<Password>Sup3rS3cret</Password>'])(
    'treats "%s" as a likely password', (content) => expect(idsOf(hits('Simple Passwords1', content))).toEqual(['passwords-in-files']));
  test.each(['tests passed: 1400', 'bypass: enabled', 'password=null', 'password = ${DB_PASSWORD}', 'password: ********', '"password_manager": {', 'basepass: 29000', 'password=$password'])(
    'still leaves out "%s"', (content) => expect(idsOf(hits('Simple Passwords1', content))).toEqual([]));
  test.each(['sha512crypt', 'Apr1 MD5', 'Wordpress', 'Age Secret Key'])('reports %s matches', (pattern) => {
    expect(idsOf(hits(pattern, 'x'))).toEqual(['passwords-in-files']);
  });
  test('reports a service file anyone can replace, even in the user’s own folder', () => {
    const service = (identity: string) => WHOAMI + section('SERVICE path vulnerable check', `Identity ${identity} has 'FullControl' perms for C:\\Users\\bob\\svc.exe`);
    expect(idsOf(service('Everyone'))).toContain('service-binary');
    expect(idsOf(service('DEMO-PC\\bob'))).toContain('service-binary');
  });
  test('counts everything it leaves out', () => {
    const text = WHOAMI + section('Checking user permissions on running processes', "Identity DEMO-PC\\bob has 'FullControl' perms for C:\\Users\\bob\\a.exe", "Identity BUILTIN\\Administrators has 'FullControl' perms for C:\\b.exe")
      + section(SEARCH, "C:\\Program Files\\App\\passwords.txt contains the word 'pass'", "C:\\Users\\bob\\user.txt contains the word 'user' -excluding the 'users' directory");
    expect(analyze(parseScan(text)).omitted).toEqual({ administratorAccess: 1, ownFiles: 1, unlikelyFiles: 0, otherNames: 2, redLines: 0, alertLines: 0, passwordLines: 0 });
  });
  test.each([
    ['C:\\Windows\\System32\\inetsrv\\appcmd.exe exists!', 'APPcmd Check'],
    ['HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer).AlwaysInstallElevated = 1', 'Always Install Elevated Check'],
    ['-a----  1/1/2026  Groups.xml', 'Group Policy Password Check'],
    ['Everyone has Read to Backups', 'SMB SHARES'],
    ['[?] gMSA membership DACLs mention broad trustees; ACE rights', 'ACTIVE DIRECTORY / IDENTITY MISCONFIG CHECKS'],
    ['Possible MCaffee Site List Found: C:\\x\\SiteList.xml', SEARCH],
    ["Pattern: 'pass' found in C:\\Users\\bob\\logins.xlsx", SEARCH],
  ])('lists "%s" for review', (line, title) => expect(reviewOf(section(title, line))).toEqual([line]));
  test('does not call repeated sign-in names a password, but still lists them', () => {
    const names = section('Additonal Winlogon Credentials Check', 'CORP', 'alice', 'CORP', 'alice');
    expect(idsOf(names)).toEqual([]);
    expect(reviewOf(names)).toHaveLength(4);
    expect(reviewOf(section('Additonal Winlogon Credentials Check', 'alice', 'hunter2'))).toHaveLength(2);
  });
});

describe('mixed and coloured scans', () => {
  const exe = '╔══════════╣ Wdigest (T1003.001)\n    Wdigest is active\n';
  const ps1 = section('UAC Settings', 'EnableLUA value not equal to 1');
  test('reads both versions from one paste, in either order', () => {
    expect(idsOf(exe + ps1).toSorted()).toEqual(['uac-disabled', 'wdigest']);
    expect(idsOf(`${ps1}\n${exe}`).toSorted()).toEqual(['uac-disabled', 'wdigest']);
  });
  test('is not misled by a line that only looks like a heading', () => {
    expect(idsOf(`${exe}=========|| x\n`)).toEqual(['wdigest']);
  });
  test('ignores an old scan quoted inside a searched file', () => {
    const quoted = section(SEARCH, 'Possible Password found: IPs', 'C:\\old.txt', 'IPs triggered', '> ╔══════════╣ Wdigest', '      Wdigest is active');
    expect(idsOf(ps1 + quoted)).toEqual(['uac-disabled']);
  });
  test('reads coloured headings', () => {
    expect(idsOf(ps1.replace(/^(=.*)$/m, '\x1b[94m$1\x1b[0m'))).toEqual(['uac-disabled']);
  });
});

test('stays fast on long hostile ps1 lines', () => {
  const long = 'a'.repeat(200_000);
  const text = section('STARTUP APPS Registry Check', `${long} has ownership of C:\\x`, `Identity ${long} has 'Write' perms for C:\\x`)
    + section('Checking for Unquoted Service Paths', `PathName: C:\\${'a '.repeat(50_000)}`) + hits('Simple Passwords1', 'password'.repeat(20_000)) + hits('Simple Passwords1', '<password'.repeat(20_000));
  const started = performance.now();
  analyze(parseScan(text));
  shownText(text);
  expect(performance.now() - started).toBeLessThan(3000);
});

describe('a second scan', () => {
  const MAIN = '════════════╣ System Information ╠════════════';
  const EXE = '╔══════════╣ Wdigest (T1003.001)\n    Wdigest is active\n';
  const HISTORY = 'PowerShell History (Password Search Only)';

  test.each([
    ['history', section(HISTORY, MAIN, 'mysql hunter2')],
    ['the clipboard', section('ClipBoard text found:', MAIN, 'hunter2')],
    ['the clipboard, after a quoted heading', section('ClipBoard text found:', '=========|| WDigest Check', MAIN, 'hunter2')],
    ['a searched file', section(SEARCH, 'Possible Password found: IPs', 'C:\\old.txt', 'IPs triggered', MAIN, EXE, 'the admin login is hunter2')],
  ])('quoted inside %s stays hidden, makes no findings and is pointed out', (_name, text) => {
    expect(shownText(text)).not.toContain('hunter2');
    expect(idsOf(text)).toEqual([]);
    expect(parseScan(text).repairs.embeddedScan).toBe(true);
  });
  test.each([['the registry search', 'Registry Password Check'], ['the file search', SEARCH]])('added after %s is read separately', (_name, title) => {
    const first = section(title, 'Possible Password Found: HKEY_CURRENT_USER\\Demo\\Pass hunter2');
    const text = `${first}\n${MORE_OUTPUT_MARKER}\n${EXE}`;
    expect(idsOf(text)).toContain('wdigest');
    expect(shownText(text)).not.toContain('hunter2');
    expect(parseScan(text).repairs.embeddedScan).toBe(false);
  });
  test('ignores markers with nothing after them', () => {
    expect(idsOf(`${EXE}\n${MORE_OUTPUT_MARKER}\n${MORE_OUTPUT_MARKER}\n`)).toEqual(['wdigest']);
  });
});

test('a command with redirected output does not end its section', () => {
  const text = section('HKCU Recently Run Commands', 'C:\\tools\\db.exe -x>out.log', 'notepad');
  expect(allSections(parseScan(text).sections).at(-1)!.lines.map((l) => l.text)).toContain('notepad');
});

test.each(['Everyone DEMO-PC\\bob', 'BUILTIN\\Users DEMO-PC\\bob', 'DEMO-PC\\bob Everyone'])('access shared with "%s" is not just the user’s own', (identity) => {
  const text = WHOAMI + section('Checking user permissions on running processes', `Identity ${identity} has 'FullControl' perms for C:\\Users\\bob\\a.exe`);
  expect(idsOf(text)).toContain('writable-executable');
});

test.each(['match', 'access', 'fileSearch', 'mask', 'passwords', 'services', 'system', 'users', 'programs', 'ps1'])('rules/%s can be loaded first', async (name) => {
  vi.resetModules();
  await expect(import(`./${name}.ts`)).resolves.toBeDefined();
});
