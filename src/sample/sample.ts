/**
 * A made-up scan. The host, users and secrets are invented; the wording follows the
 * winPEAS source (commit f96ba75) so that it exercises the real rules.
 */
const E = '\x1b[';
const red = (s: string) => `${E}1;31m${s}${E}0m`;
const green = (s: string) => `${E}1;32m${s}${E}0m`;
const gray = (s: string) => `${E}1;90m${s}${E}0m`;
const cyan = (s: string) => `${E}36m${s}${E}0m`;
const blue = (s: string) => `${E}34m${s}${E}0m`;
const key = (k: string, v: string) => `${E}1;37m    ${k}: ${E}0m${v}`;
const LC = `${E}1;36m`;
const main = (t: string) => `\n\n${LC}${'═'.repeat(36)}╣ ${E}1;32m${t}${LC} ╠${'═'.repeat(36)}${E}0m`;
const sub = (t: string, ids: string) => `\n${LC}╔${'═'.repeat(10)}╣ ${E}1;32m${t} ${E}1;90m(${ids})${E}0m${E}0m`;
const HT = 'https://book.hacktricks.wiki/en/windows-hardening/windows-local-privilege-escalation/index.html';
const link = (note: string, anchor: string) => `${LC}╚ ${E}1;34m${note} ${E}1;33m${HT}#${anchor}${E}0m`;
const info = (t: string) => `${LC}╚ ${E}1;34m${t}${E}0m`;
const separator = gray(`   ${'='.repeat(97)}`) + '\n';

export const SAMPLE_SCAN = [
  `${E}33m  WinPEAS-ng${E}0m${E}33m by @hacktricks_live${E}0m`,
  `${E}33m  [+] ${E}1;32mLegend:${E}0m`,
  `${E}1;31m         Red${E}1;37m                Indicates a special privilege over an object or something is misconfigured${E}0m`,

  main('System Information'),
  sub('Basic System Information', 'T1082'),
  key('OS Name', 'Microsoft Windows 10 Pro'),
  key('Hostname', 'DEMO-WS01'),
  key('CurrentBuild', '19045'),
  sub('Windows Version Vulnerabilities', 'T1082,T1068'),
  info('Definitions date: 2026-12-01'),
  info('Matched 2 known exploited vulnerability candidates for this Windows version; missing QFE entries do not establish exploitability.'),
  info('    CVE-2024-30088 KB5039211 [Important] Elevation of Privilege'),
  info('    CVE-2024-38080 KB5040427 [Important] Elevation of Privilege'),
  sub('Wdigest', 'T1003.001'),
  green('    Wdigest is not enabled'),
  sub('LSA Protection', 'T1003.001'),
  red('    LSA Protection is not enabled'),
  sub('Credentials Guard', 'T1003.001'),
  red('    CredentialGuard is not enabled'),
  sub('AV Information', 'T1518.001'),
  green('    Some AV was detected, search for bypasses'),
  sub('UAC Status', 'T1548.002'),
  key('EnableLUA', '1'),
  key('LocalAccountTokenFilterPolicy', '1'),
  `${E}1;31m      [*] LocalAccountTokenFilterPolicy set to 1.\r\n      [+] Any local account can be used for lateral movement.${E}0m`,
  sub('Checking WSUS', 'T1072,T1068'),
  gray('    Not Found'),
  sub('Checking AlwaysInstallElevated', 'T1548.002'),
  link('', 'alwaysinstallelevated'),
  gray('    HKLM policy value: 1'),
  gray('    HKCU policy value: 1'),
  red('    Both AlwaysInstallElevated policy values are 1: review elevated MSI installation for this user (value types and effective policy are unverified).'),

  main('Users Information'),
  sub('Users', 'T1087.001'),
  link('Check if you have some admin equivalent privileges', 'users--groups'),
  `  Current user: ${E}1;35mbob${E}0m`,
  '  Current groups: Domain Users, Everyone, Users, Interactive',
  separator,
  `    DEMO-WS01\\${cyan('alice')}: Local administrator`,
  `    DEMO-WS01\\${blue('Guest')}(Disabled)`,
  sub('Current process token privileges', 'T1134.001'),
  info('  Token-manipulation context: SeImpersonatePrivilege=not present, SeDebugPrivilege=not present'),
  key('SeShutdownPrivilege', 'DISABLED'),
  key('SeChangeNotifyPrivilege', 'SE_PRIVILEGE_ENABLED_BY_DEFAULT, SE_PRIVILEGE_ENABLED'),
  sub('Looking for AutoLogon credentials', 'T1552.002'),
  red('    Plaintext AutoLogon password found in Winlogon registry values'),
  '    DefaultDomainName             :  DEMO-WS01',
  '    DefaultUserName               :  alice',
  '    DefaultPassword               :  Example-Passw0rd!',

  main('Services Information'),
  sub('Interesting Services -non Microsoft-', 'T1007'),
  link('Check if you can overwrite some service binary or perform a DLL hijacking, also check for unquoted paths', 'services'),
  `    AcmeUpdater(Acme Corp - Acme Updater Service)[${red('C:\\Program Files\\Acme Tools\\updater.exe')}] - Auto - Running - ${red('No quotes and Space detected')}`,
  separator,
  `    BackupAgent(Demo Backup - Backup Agent)[${red('C:\\Backup\\agent.exe')}] - Auto - Running`,
  `    ${red('File Permissions: Authenticated Users [Allow: WriteData/CreateFiles]')}`,
  `    ${red('Possible DLL Hijacking in binary folder: C:\\Backup (Authenticated Users [Allow: WriteData/CreateFiles])')}`,
  separator,
  sub('Modifiable Services', 'T1543.003'),
  link('Check if you can modify any service', 'services'),
  red('    LOOKS LIKE YOU CAN MODIFY OR START/STOP SOME SERVICE/s:'),
  `    PrintHelper: ${red('ChangeConfig')}, ${E}33mStart${E}0m`,
  `    DemoSync: ${E}33mGenericExecute (Start/Stop)${E}0m`,
  sub('Checking write permissions in PATH folders (DLL Hijacking)', 'T1574.001'),
  green('    C:\\Windows\\system32'),
  red('    (DLL Hijacking) C:\\Python27: Authenticated Users [Allow: AppendData/CreateDirectories]'),

  main('Applications Information'),
  sub('Autorun Applications', 'T1547.001'),
  '',
  '    RegPath: HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
  '    Key: DemoTray',
  `    Folder: ${red('C:\\DemoTray')}`,
  `    ${red('FolderPerms: Users [Allow: WriteData/CreateFiles]')}`,
  '    File: C:\\DemoTray\\tray.exe',
  separator,

  main('Windows Credentials'),
  sub('Checking Credential manager', 'T1555.004'),
  `    [!] ${E}33mWarning:${E}0m if password contains non-printable characters, it will be printed as unicode base64 encoded string`,
  gray('    Not Found'),
  sub('Looking for saved Wifi credentials', 'T1552.001'),
  `${E}1;31m   SSID         :       'DemoWifi\n'   password     :       'example-wifi-key'  \n\n${E}0m`,

  main('Interesting files and registry'),
  sub('PSReadLine history with plaintext credential arguments', 'T1552.003'),
  red('    Credential argument in C:\\Users\\bob\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt (line 42, password option; value redacted)'),
  gray('    A command in history does not prove that the credential still works or belongs to a privileged account.'),
  `\n${LC}╔${'═'.repeat(10)}╣ ${E}1;32mEnumerating machine and user certificate files\n ${E}1;90m(T1552.004)${E}0m${E}0m`,
  '  Issuer             : CN=Demo Root CA',
  red('  Certificate can be used for authentication'),
].join('\r\n');
