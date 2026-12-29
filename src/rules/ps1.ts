import type { Scan } from '../parser/types';
import { accessIn } from './access';
import { filesNamedLikePasswords, filesWithLikelyPasswords, registryPasswords } from './fileSearch';
import { linesIn, sectionsNamed } from './match';
import type { Evidence, Rule } from './types';

type Finder = (scan: Scan) => readonly Evidence[];

const WHOAMI = /^(Check Token access|Check if you are inside)/i;
const PRIVILEGES = 'SeImpersonate|SeAssignPrimaryToken|SeDebug|SeBackup|SeRestore|SeTakeOwnership|SeLoadDriver|SeTcb|SeCreateToken|SeManageVolume';
const GROUPS = 'Backup Operators|Server Operators|Account Operators|Print Operators|DnsAdmins|Hyper-V Administrators|Domain Admins|Enterprise Admins|Group Policy Creator Owners';

/**
 * Domain, user, password and three alternates are printed as bare lines, and missing ones are
 * skipped. Three or more usually include a password, unless they are the same names twice.
 */
const winlogonValues: Finder = (scan) =>
  sectionsNamed(scan, /^Additonal Winlogon Credentials/i).filter((s) => !s.partial).flatMap((section) => {
    const lines = section.lines.filter((line) => line.text.trim());
    const distinct = new Set(lines.map((line) => line.text.trim().toLowerCase())).size;
    return distinct >= 3 ? [{ sectionTitle: section.title, lines }] : [];
  });

const wifiKeys: Finder = (scan) =>
  sectionsNamed(scan, /^Checking for WiFi passwords/i).flatMap((section) =>
    section.lines.flatMap((line, index) => {
      if (!/^\s*Key Content\s*:\s*\S/i.test(line.text)) return [];
      const name = section.lines.slice(0, index).findLast((l) => /^\s*SSID name\s*:/i.test(l.text));
      return [{ sectionTitle: section.title, lines: name ? [name, line] : [line] }];
    }));

/** winPEAS lists every unquoted path; only a space before the program name matters. */
const unquotedPaths: Finder = (scan) =>
  sectionsNamed(scan, /^Checking for Unquoted Service Paths/i).flatMap((section) =>
    section.lines.flatMap((line, index) => {
      if (!/^PathName:\s*[A-Z]:\\(?:(?!\.exe)[^\n])* (?:(?!\.exe)[^\n])*\.exe/i.test(line.text.slice(0, 1000))) return [];
      const name = section.lines[index - 1];
      return [{ sectionTitle: section.title, lines: name ? [name, line] : [line] }];
    }));

const installerPolicy: Finder = (scan) => {
  const found = linesIn(/^Always Install Elevated/i, /^HK(?:LM|CU):.*AlwaysInstallElevated = 1/i)(scan);
  return new Set(found.map((e) => e.lines[0]?.text.slice(0, 4).toUpperCase())).size === 2 ? found : [];
};

const updateServer: Finder = (scan) => {
  const section = /^WSUS check/i;
  return linesIn(section, /^\s*1\s*$/)(scan).length > 0 ? linesIn(section, /WUServer\s*:\s*http:/i)(scan) : [];
};

/** How winPEAS.ps1 reports issues that the .exe rules already explain. */
export const PS1_FINDERS: Readonly<Record<string, Finder>> = {
  'registry-hives': linesIn(/^SAM \/ SYSTEM Backup/i, /\\(?:repair|RegBack)\\\S+ Found!/i),
  'unattend-file': linesIn(/^Unattended Files Check/i, /^[A-Z]:\\.+ found\.$/i),
  'powershell-history': linesIn(/^PowerShell History/i, /^(?!=).*(?:passw|pwd|secret|credential|-pass?\b)/i),
  'wifi-password': wifiKeys,
  'service-binary': accessIn(/^SERVICE path vulnerable/i, { includeOwnFiles: true }),
  'service-registry': accessIn(/^Checking Service Registry/i, { includeOwnFiles: true }),
  'unquoted-service-path': unquotedPaths,
  'token-privileges': linesIn(WHOAMI, new RegExp(String.raw`^\s*(?:${PRIVILEGES})Privilege\s.*(?:Enabled|Disabled)`, 'i')),
  'powerful-group': linesIn(WHOAMI, new RegExp(String.raw`^\S.*\\(?:${GROUPS})\s`, 'i')),
  'filtered-admin': linesIn(WHOAMI, /^BUILTIN\\Administrators\s.*deny only/i),
  'autorun-writable': accessIn(/^STARTUP APP/i),
  'scheduled-task-writable': accessIn(/^Testing access to c:\\windows\\system32\\tasks/i, { includeOwnFiles: true }),
  'writable-executable': accessIn(/^Checking user permissions on running processes/i),
  'always-install-elevated': installerPolicy,
  'wsus-http': updateServer,
  'uac-disabled': linesIn(/^UAC Settings/i, /EnableLUA value not equal to 1/i),
  wdigest: linesIn(/^WDigest Check/i, /^Value 1 found/i),
  'credential-protection': linesIn(/^(LSA Protection|Credential Guard) Check/i, /LSA Protection Disabled|LsaCfgFlags Disabled/i),
};

const DEFAULT_PROFILES = /\\(?:Public|Default|Default User|All Users)$/i;
const isOwnOrShared = (path: string, scan: Scan): boolean =>
  DEFAULT_PROFILES.test(path)
  || path.toLowerCase().endsWith(`\\${scan.host.user?.split('\\').at(-1)?.toLowerCase() ?? '\n'}`);

/** Issues that only winPEAS.ps1 reports. */
export const ps1Rules: readonly Rule[] = [
  {
    id: 'possible-autologon-password',
    title: 'An automatic sign-in password may be stored',
    severity: 'high',
    category: 'Passwords',
    meaning: 'Windows has automatic sign-in details saved in the registry. This version of winPEAS prints them without labels, so one of the values may be a password.',
    impact: 'Anyone who can read the registry key would get that password.',
    verify: 'Look for a DefaultPassword value: `reg query "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"`',
    fix: 'Turn off automatic sign-in, delete the DefaultPassword value and change the password.',
    find: winlogonValues,
  },
  {
    id: 'registry-passwords',
    title: 'The registry may contain passwords',
    severity: 'medium',
    category: 'Passwords',
    meaning: 'winPEAS found registry entries whose name or value looks like a password.',
    impact: 'A working password there could open another account. Many matches are ordinary settings.',
    verify: 'Open Registry Editor (`regedit`) and look at the listed key.',
    fix: 'Remove stored passwords and change any that were exposed.',
    find: registryPasswords,
  },
  {
    id: 'cloud-credentials',
    title: 'Saved cloud login files were found',
    severity: 'high',
    category: 'Passwords',
    meaning: 'This computer has files that AWS, Azure or Google Cloud tools use to stay signed in.',
    impact: 'Someone who copies them may be able to use that cloud account without the password.',
    verify: 'Open the listed file under C:\\Users and see which account it belongs to and whether it has expired.',
    fix: 'Sign out of the cloud tool, delete old files and replace long-lived keys with short sign-ins.',
    find: linesIn(/^Cloud Credentials Check/i, / found!$/i),
  },
  {
    id: 'passwords-in-files',
    title: 'Files may contain passwords',
    severity: 'medium',
    category: 'Passwords',
    meaning: 'winPEAS searched files for text that looks like a password or key. These are the likelier matches, with people’s own files first.',
    impact: 'A working password in a readable file could open another account. Many matches are harmless, such as settings or log messages.',
    verify: 'Open a listed file and search it for “password”. Start at the top of the list.',
    fix: 'Remove passwords from files, change any that were exposed and use a password manager.',
    find: filesWithLikelyPasswords,
  },
  {
    id: 'share-access',
    title: 'A shared folder is open to ordinary users',
    severity: 'medium',
    category: 'Users',
    meaning: 'A folder shared on the network can be changed by people who aren’t administrators.',
    impact: 'They could read or replace files that others rely on.',
    verify: 'List shares and their permissions: `Get-SmbShare | Get-SmbShareAccess`',
    fix: 'Limit the share to the people who need it.',
    find: linesIn(/^SMB SHARES/i, /^(?!BUILTIN\\Administrators|NT AUTHORITY\\SYSTEM).+ has (?:Full|Change) to (?!IPC\$).+/i),
  },
  {
    id: 'other-user-folders',
    title: 'Another user’s folder can be read',
    severity: 'medium',
    category: 'Users',
    meaning: 'This user can open the personal folder of a different account.',
    impact: 'It may hold documents, saved logins or keys.',
    verify: 'Check the folder’s permissions: `icacls "<folder>"`',
    fix: 'Remove access for everyone except the folder’s owner and administrators.',
    find: (scan) => linesIn(/^USER DIRECTORY ACCESS/i, /^Read Access to [A-Z]:\\/i, (line) => !isOwnOrShared(line.text, scan))(scan),
  },
  {
    id: 'password-named-files',
    title: 'Files have “pass” in their name',
    severity: 'low',
    category: 'Passwords',
    meaning: 'These file or folder names contain “pass”. Only the name was checked, so words like “passed” count too.',
    impact: 'Some people keep passwords in a file named after them.',
    verify: 'Look for names that suggest a password list and open those.',
    fix: 'Move passwords into a password manager and delete the files.',
    find: filesNamedLikePasswords,
  },
];
