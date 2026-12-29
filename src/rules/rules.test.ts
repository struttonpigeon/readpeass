import { describe, expect, test } from 'vitest';
import { parseScan } from '../parser/parse';
import { SAMPLE_SCAN } from '../sample/sample';
import { analyze, RULES } from './analyze';
import { CHECK_TITLES } from '../parser/titles';
import { MASK, maskSecrets } from './mask';
import { ps1Rules } from './ps1';

const RED = '\x1b[1;31m';
const scanOf = (title: string, ...lines: string[]) => [`╔══════════╣ ${title}`, ...lines].join('\n');
const idsOf = (text: string) => analyze(parseScan(text)).findings.map((f) => f.id);

/** One line set per rule that must be reported, in winPEAS's own wording. */
const POSITIVE: readonly [string, string, ...string[]][] = [
  ['autologon-password', 'Looking for AutoLogon credentials (T1552.002)', '    DefaultPassword               :  x'],
  ['gpp-password', 'Cached GPP Passwords', '    Found C:\\ProgramData\\Groups.xml', '    cpassword: abc'],
  ['registry-hives', 'Exposed SAM, SECURITY and SYSTEM registry hives', '    Readable SAM VSS shadow copy: \\\\?\\GLOBALROOT\\x'],
  ['registry-hives', 'Exposed SAM, SECURITY and SYSTEM registry hives', '    Unsafe live hive ACL: C:\\Windows\\System32\\config\\SAM'],
  ['unattend-file', 'Unattend Files', '    C:\\Windows\\Panther\\Unattend.xml'],
  ['powershell-history', 'PSReadLine history with plaintext credential arguments', '    Credential argument in C:\\h.txt (line 1, x; value redacted)'],
  ['credential-manager', 'Checking Credential manager', '     Username: bob', '     Password: hunter2'],
  ['wifi-password', 'Looking for saved Wifi credentials', "   SSID         :       'a", "'   password     :       'b'"],
  ['wifi-password', 'Looking for saved Wifi credentials', "   password     :       'b'"],
  ['wifi-password', 'Looking for saved Wifi credentials', '    HomeWifi                      :  key1'],
  ['modifiable-service', 'Modifiable Services', '    Svc: AllAccess, Start'],
  ['modifiable-service', 'Modifiable Services', '    Svc: GenericWrite (ChangeConfig)'],
  ['service-registry', 'Service registry ACL review', '    HKLM\\system\\currentcontrolset\\services\\Svc (Users [Allow: SetValue])'],
  ['service-binary', 'Interesting Services -non Microsoft-', '    Svc(X)[C:\\x.exe] - Auto', '    File Permissions: Users [Allow: AllAccess]'],
  ['service-folder', 'Interesting Services -non Microsoft-', '    Svc(X)[C:\\x.exe]', '    Possible DLL Hijacking in binary folder: C:\\ (Users)'],
  ['unquoted-service-path', 'Interesting Services -non Microsoft-', '    Svc(X)[C:\\a b\\x.exe] - No quotes and Space detected'],
  ['token-privileges', 'Current process token privileges', '    SeImpersonatePrivilege: SE_PRIVILEGE_ENABLED'],
  ['token-privileges', 'Current Token privileges', '    SeBackupPrivilege: DISABLED'],
  ['powerful-group', 'Users', '  Current groups: Domain Users, Backup Operators, Users'],
  ['filtered-admin', 'Current process token privileges', '  [!] Confirmed medium, limited local administrator token: the'],
  ['autorun-writable', 'Autorun Applications', '    RegPath: HKLM\\Run', '    FilePerms: Users [Allow: AllAccess]'],
  ['scheduled-task-writable', 'Scheduled Applications --Non Microsoft--', '    (Acme) T: C:\\t.exe', '    Permissions file (current user): C:\\t.exe: Users [Allow: AllAccess]'],
  ['path-folder', 'Checking write permissions in PATH folders (DLL Hijacking)', '    (DLL Hijacking) C:\\Py: Users [Allow: AllAccess]'],
  ['writable-executable', 'Executable file write-ACL candidates (can be slow)', '     File Permissions "C:\\t.bat": Users [Allow: AllAccess]'],
  ['always-install-elevated', 'Checking AlwaysInstallElevated', '    Both AlwaysInstallElevated policy values are 1: review'],
  ['always-install-elevated', 'Checking AlwaysInstallElevated', '    AlwaysInstallElevated set to 1 in HKLM!', '    AlwaysInstallElevated set to 1 in HKCU!'],
  ['wsus-http', 'Checking WSUS', '    WSUS is using http: http://wsus', '    And UseWUServer is equals to 1, so it is vulnerable!'],
  ['known-cves', 'Windows Version Vulnerabilities', '╚     CVE-2024-30088 KB5039211 [Important] Elevation'],
  ['point-and-print', 'PrintNightmare PointAndPrint Policies', '      [!] Point and Print policy review candidate: an explicit'],
  ['writable-hklm', 'Known HKLM descendants writable by standard users', '  [!] HKLM\\SOFTWARE\\X -> Users (SetValue)'],
  ['uac-disabled', 'UAC Status', '      [*] EnableLUA != 1, UAC policies disabled.'],
  ['wdigest', 'Wdigest', '    Wdigest is active'],
  ['remote-local-admin', 'UAC Status', '      [*] LocalAccountTokenFilterPolicy set to 1.'],
  ['credential-protection', 'LSA Protection', '    LSA Protection is not enabled'],
  ['no-antivirus', 'AV Information', '    No AV was detected!!'],
];

/** Lookalike wording that must not be reported. */
const NEGATIVE: readonly [string, ...string[]][] = [
  ['Modifiable Services', '    No ChangeConfig right observed among the named services inspected; remaining access may be unknown.'],
  ['Modifiable Services', '    LOOKS LIKE YOU CAN MODIFY OR START/STOP SOME SERVICE/s:', '    Svc: GenericExecute (Start/Stop)'],
  ['Checking AlwaysInstallElevated', '    Only one AlwaysInstallElevated policy value is 1; the two-policy condition'],
  ['Checking AlwaysInstallElevated', '    AlwaysInstallElevated set to 1 in HKLM!'],
  ['Checking WSUS', '    WSUS is using http: http://wsus', '    But UseWUServer is equals to 0, so it is not vulnerable!'],
  ['Wdigest', '    Wdigest is not enabled'],
  ['LSA Protection', '    LSA Protection is active'],
  ['UAC Status', '      [*] LocalAccountTokenFilterPolicy set to 0 and FilterAdministratorToken != 1.'],
  ['Exposed SAM, SECURITY and SYSTEM registry hives', '    No unsafe live hive ACLs or readable registry hive copies were found.'],
  ['Autorun Applications', '    RegPath: HKCU\\Run', '    FilePerms: bob [Allow: AllAccess]'],
  ['Current process token privileges', '    SeShutdownPrivilege: DISABLED', '╚   Token-manipulation context: SeDebugPrivilege=not present'],
  ['Checking Credential manager', '    [!] Warning: if password contains non-printable characters, it will be'],
  ['Known HKLM descendants writable by standard users', '  [-] None of the tracked HKLM keys are writable by low-privileged groups.'],
  ['Windows Version Vulnerabilities', '╚ CVE-2024-30088: patch status unknown for build 1.2; this fixed-build'],
  ['Looking for AutoLogon credentials', '    DefaultUserName               :  bob'],
];

describe('rules', () => {
  test.each(POSITIVE)('%s is reported in "%s"', (id, title, ...lines) => {
    expect(idsOf(scanOf(title, ...lines))).toEqual([id]);
  });
  test('every rule has a positive case', () => {
    const covered = [...POSITIVE.map(([id]) => id), ...ps1Rules.map((r) => r.id)]; // the rest are in ps1.test.ts
    expect(new Set(covered)).toEqual(new Set(RULES.map((r) => r.id)));
  });
  test.each(NEGATIVE)('nothing is reported in "%s" for: %s', (title, ...lines) => {
    expect(idsOf(scanOf(title, ...lines))).toEqual([]);
  });
  test('a user’s own files are not reported as writable programs', () => {
    const text = scanOf('Executable file write-ACL candidates', '     File Permissions "C:\\Users\\bob\\a.exe": bob [Allow: AllAccess]',
      `${RED}     File Permissions "C:\\Shared\\b.exe": Users [Allow: AllAccess]\x1b[0m`);
    expect(analyze(parseScan(text)).findings[0]!.evidence).toHaveLength(1);
  });
});

describe('analyze', () => {
  const report = analyze(parseScan(SAMPLE_SCAN));

  test('puts the most severe findings first', () => {
    expect(report.findings.slice(0, 3).map((f) => f.id)).toEqual(['autologon-password', 'always-install-elevated', 'powershell-history']);
  });
  test('shows the service name with its permissions', () => {
    const lines = report.findings.find((f) => f.id === 'service-binary')!.evidence[0]!.lines;
    expect(lines[0]!.text).toContain('BackupAgent');
    expect(lines[1]!.text).toContain('File Permissions');
  });
  test('takes help links from the scan and accepts only https', () => {
    expect(report.findings.find((f) => f.id === 'modifiable-service')!.links[0]).toMatch(/^https:\/\/book\.hacktricks/);
    const unsafe = scanOf('Wdigest', '╚ x javascript:alert(1) http://a.test', '    Wdigest is active');
    expect(analyze(parseScan(unsafe)).findings[0]!.links).toEqual([]);
  });
  test('accounts for every red line in the scan', () => {
    const shown = new Set([
      ...report.findings.flatMap((f) => f.evidence.flatMap((e) => e.lines)),
      ...report.review.flatMap((g) => g.lines),
    ].map((l) => l.number));
    const inSections = report.scan.lines.filter((l) => l.number > 6 && l.segments.some((s) => s.color === 'red'));
    expect(inSections.filter((l) => !shown.has(l.number))).toEqual([]);
  });
  test('lists unexplained red lines for review', () => {
    expect(report.review.map((g) => g.sectionTitle)).toContain('Enumerating machine and user certificate files');
  });
});

describe('maskSecrets', () => {
  test.each([
    ['    DefaultPassword               :  hunter2'],
    ["   password     :       'hunter2'"],
    ['    cpassword: hunter2'],
    ['<Password><Value>hunter2</Value></Password>'],
    ['<User cpassword="hunter2" name="bob"/>'],
    ['net use \\\\srv /user:bob /p:hunter2'],
    ['tool -Password hunter2 -v'],
    ['https://bob:hunter2@example.test/x'],
    ['Server=db;User=sa;Pwd=hunter2;'],
    ['net user svc hunter2 /add'],
    ['net use \\\\srv\\share hunter2 /user:dom\\bob'],
    ['net use \\\\srv\\share /user:dom\\bob hunter2'],
    ['schtasks /create /ru bob /rp hunter2'],
    ['curl -u admin:hunter2 http://x'],
    ['ConvertTo-SecureString "hunter2" -AsPlainText -Force'],
    ['tool /password "my secret hunter2 phrase" /v'],
    ['    DB_PASS: hunter2'],
    ['  Hash:    hunter2'],
  ])('hides the value in %s', (text) => {
    expect(maskSecrets(text)).not.toContain('hunter2');
    expect(maskSecrets(text)).toContain(MASK);
  });
  test('hides NT hashes', () => {
    expect(maskSecrets('Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::')).not.toContain('31d6');
  });
  test('hides unlabelled lines in sections that print raw secrets, but keeps paths', () => {
    expect(maskSecrets('hunter2', 'Clipboard text')).toBe(MASK);
    expect(maskSecrets('    C:\\Unattend.xml', 'Unattend Files')).toContain('Unattend.xml');
  });
  test('hides NTLM responses', () => {
    const response = `bob::DEMO:1122334455667788:${'ab'.repeat(16)}:0101${'cd'.repeat(20)}`;
    expect(maskSecrets(`  captured ${response}`)).toBe(`  captured ${MASK}`);
  });
  test('hides Wi-Fi keys and registry values that have no label', () => {
    expect(maskSecrets('    HomeWifi                      :  hunter2', 'Looking for saved Wifi credentials')).not.toContain('hunter2');
    expect(maskSecrets('hunter2', 'Looking for possible regs with creds')).toBe(MASK);
  });
  test.each([
    '    Plaintext AutoLogon password found in Winlogon registry values',
    '    SeCreateTokenPrivilege: SE_PRIVILEGE_ENABLED',
    '    SeAssignPrimaryTokenPrivilege: DISABLED',
    '    LocalAccountTokenFilterPolicy: 1',
    '    Not Found',
  ])('leaves an ordinary line alone: %s', (line) => {
    expect(maskSecrets(line)).toBe(line);
  });
});

test('no rule or mask stalls on long hostile lines', () => {
  const units = ['\\services\\(', 'Readable ', 'pwd', ' ', "'", ': ', '-u a', 'net user ', '/p ', '<value>', 'a::', '//a:', 'File Permissions: '];
  const lines = units.map((unit) => `    ${unit.repeat(20_000 / unit.length)}x`);
  const text = CHECK_TITLES.filter((title) => /service|wifi|SAM|logon|Users$|PATH|Autorun|Scheduled|Unattend|regs/i.test(title))
    .map((title) => scanOf(title, ...lines)).join('\n');
  const started = performance.now();
  analyze(parseScan(text));
  lines.forEach((line) => maskSecrets(line));
  expect(performance.now() - started).toBeLessThan(4000);
});
