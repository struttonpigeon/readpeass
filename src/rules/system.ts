import { linesIn, notesIn, sectionsNamed } from './match';
import type { Rule } from './types';

const category = 'System';
const INSTALLER = /^Checking AlwaysInstallElevated/i;
const LEGACY_INSTALLER = /AlwaysInstallElevated set to 1 in HK(LM|CU)/i;

export const systemRules: readonly Rule[] = [
  {
    id: 'always-install-elevated',
    title: 'Any user may be able to install software as the system',
    severity: 'critical',
    category,
    meaning: 'A setting called AlwaysInstallElevated is on. It runs Windows Installer (.msi) packages with full system rights, whoever starts them.',
    impact: 'Any user who can run an installer package could gain full control of the computer.',
    verify: 'Both values must be 1: `reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer`, then the same under HKCU.',
    fix: 'Disable “Always install with elevated privileges” in Group Policy for both the computer and the user.',
    find: (scan) => {
      const current = linesIn(INSTALLER, /Both AlwaysInstallElevated policy values are 1/i)(scan);
      if (current.length > 0) return current;
      // Older releases print one line per hive, and both are needed.
      const legacy = linesIn(INSTALLER, LEGACY_INSTALLER)(scan);
      const hives = new Set(legacy.map((e) => LEGACY_INSTALLER.exec(e.lines[0]?.text ?? '')?.[1]?.toUpperCase()));
      return hives.size === 2 ? legacy : [];
    },
  },
  {
    id: 'wsus-http',
    title: 'Windows updates come over an unprotected connection',
    severity: 'high',
    category,
    meaning: 'This computer gets updates from a company server using HTTP, which isn’t encrypted or verified.',
    impact: 'Someone able to intercept the network traffic could pose as the update server.',
    verify: 'Check that UseWUServer is 1: `reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate /s`',
    fix: 'Set up the update server to use HTTPS and update the policy address.',
    find: (scan) =>
      sectionsNamed(scan, /^Checking WSUS/i).some((s) => s.lines.some((l) => /so it is not vulnerable/i.test(l.text)))
        ? []
        : linesIn(/^Checking WSUS/i, /WSUS is using http:/i)(scan),
  },
  {
    id: 'known-cves',
    needsHeading: true,
    title: 'Windows updates may be missing',
    severity: 'medium',
    category,
    meaning: 'This Windows version matches known vulnerabilities that attackers have used.',
    impact: 'If the updates really are missing, some of these could give full system control. This is only a version match and is often wrong.',
    verify: 'Compare the installed build (`winver`) with the fixed build on Microsoft’s page for each CVE.',
    fix: 'Install the latest Windows cumulative update.',
    find: notesIn(/^Windows Version Vulnerabilities/i, /^\s*(?:\S{1,3}\s+)?(?:CVE-\d{4}-\d+|KB\d+)(?:\s|$)/i),
  },
  {
    id: 'point-and-print',
    title: 'Printer driver rules are weakened',
    severity: 'medium',
    category,
    meaning: 'A policy makes it easier for ordinary users to install printer drivers.',
    impact: 'On systems without current updates, this can allow the “PrintNightmare” attack.',
    verify: 'Check that the Print Spooler is running (`sc.exe query spooler`) and which updates are installed.',
    fix: 'Set RestrictDriverInstallationToAdministrators to 1, and turn off the Print Spooler where it isn’t needed.',
    find: linesIn(/^PrintNightmare PointAndPrint/i, /Point and Print policy review candidate/i),
  },
  {
    id: 'writable-hklm',
    needsHeading: true,
    title: 'System-wide registry settings can be changed',
    severity: 'medium',
    category,
    meaning: 'Ordinary users can write to registry keys that affect the whole computer.',
    impact: 'It depends on what uses the key. Some are harmless; others control programs that run with higher rights.',
    verify: 'Find out which program reads the key and which account it runs as.',
    fix: 'Remove write access for ordinary users from the key.',
    find: linesIn(/^(Known HKLM descendants writable|Sample of additional writable HKLM)/i, /^\s*\[!\]\s+HK/i),
  },
  {
    id: 'uac-disabled',
    title: 'User Account Control is turned off',
    severity: 'medium',
    category,
    meaning: 'Windows no longer asks before a program uses administrator rights.',
    impact: 'Any program an administrator runs gets full rights without warning.',
    verify: 'EnableLUA should be 1: `reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v EnableLUA`',
    fix: 'Set EnableLUA to 1 and restart.',
    find: linesIn(/^UAC Status/i, /EnableLUA != 1/i),
  },
  {
    id: 'wdigest',
    title: 'Windows keeps sign-in passwords in memory',
    severity: 'medium',
    category,
    meaning: 'An outdated sign-in feature (WDigest) is on, so passwords stay readable in memory.',
    impact: 'Someone who already has administrator rights could read the passwords of people who have signed in.',
    verify: 'Check that UseLogonCredential is 1: `reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest`',
    fix: 'Set UseLogonCredential to 0.',
    find: linesIn(/^Wdigest/i, /Wdigest is active/i),
  },
  {
    id: 'remote-local-admin',
    title: 'Local administrator accounts work fully over the network',
    severity: 'low',
    category,
    meaning: 'A protection that limits local administrator accounts on remote connections is off.',
    impact: 'A local administrator password reused on several machines could be used to move between them.',
    verify: 'Check whether LocalAccountTokenFilterPolicy is 1, and whether machines share a local administrator password.',
    fix: 'Set LocalAccountTokenFilterPolicy to 0 and use Windows LAPS for unique passwords.',
    find: linesIn(/^UAC Status/i, /LocalAccountTokenFilterPolicy set to 1/i),
  },
  {
    id: 'credential-protection',
    title: 'Extra protection for passwords in memory is off',
    severity: 'low',
    category,
    meaning: 'LSA Protection or Credential Guard, which shield sign-in secrets in memory, isn’t enabled.',
    impact: 'It doesn’t give anyone access by itself, but makes stealing credentials easier for someone who is already an administrator.',
    verify: 'Open System Information (`msinfo32`) and look at the virtualization-based security entries.',
    fix: 'Turn on LSA Protection, and Credential Guard where the hardware supports it.',
    find: linesIn(/^(LSA Protection|Credentials? Guard)/i, /(LSA Protection|CredentialGuard) is not enabled/i),
  },
  {
    id: 'no-antivirus',
    title: 'No antivirus was detected',
    severity: 'low',
    category,
    meaning: 'winPEAS didn’t find a registered antivirus product.',
    impact: 'Harmful programs are less likely to be noticed. Windows Server often doesn’t report its antivirus, so this may be wrong.',
    verify: 'Check Microsoft Defender: `Get-MpComputerStatus`',
    fix: 'Turn on Microsoft Defender or install another antivirus product.',
    find: linesIn(/^AV Information/i, /No AV was detected/i),
  },
];
