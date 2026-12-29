import { entriesIn, linesIn } from './match';
import type { Rule } from './types';

const category = 'Services';
const INTERESTING_SERVICES = /^Interesting Services/i;
const CONFIG_RIGHTS = 'AllAccess|ChangeConfig|WriteDac|WriteOwner|GenericAll|GenericWrite';

export const serviceRules: readonly Rule[] = [
  {
    id: 'modifiable-service',
    needsHeading: true,
    title: 'A service’s settings can be changed',
    severity: 'high',
    category,
    meaning: 'This user appears to have permission to change how a Windows service is set up, including which program it runs.',
    impact: 'Services often run with full system rights. Whoever controls the program it starts may gain those rights.',
    verify: 'See which account the service runs as (SERVICE_START_NAME): `sc.exe qc <service>`. Then see its permissions: `sc.exe sdshow <service>`',
    fix: 'Reset the service’s permissions so only administrators can change it.',
    // "No ChangeConfig right observed" is an all-clear, so a "name: rights" shape is required.
    find: linesIn(/^Modifiable Services/i, new RegExp(String.raw`^\s*[^:]+:\s.*\b(${CONFIG_RIGHTS})\b`, 'i')),
  },
  {
    id: 'service-registry',
    title: 'A service’s registry settings may be changeable',
    severity: 'high',
    category,
    meaning: 'This user may be able to edit the registry key that defines a service.',
    impact: 'Editing it could change which program the service starts, often with full system rights.',
    verify: 'Look for deny rules and confirm write access: `Get-Acl "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\<service>" | Format-List`',
    fix: 'Remove write access for ordinary users from the service’s registry key.',
    find: linesIn(/^(Service registry ACL review|Looking if you can modify any service registry)/i, /\\services\\[^(]{1,300}\(/i),
  },
  {
    id: 'service-binary',
    title: 'A service’s program file can be replaced',
    severity: 'high',
    category,
    meaning: 'This user can write to the program file that a service runs.',
    impact: 'When the service next starts, it would run whatever is in that file, often with full system rights.',
    verify: 'Check the file’s permissions with `icacls "<path>"`, then the account it runs as with `sc.exe qc <service>`',
    fix: 'Allow only administrators to write to the file and its folder.',
    find: entriesIn(INTERESTING_SERVICES, /^\s*File Permissions:\s*\S/i),
  },
  {
    id: 'service-folder',
    title: 'A service’s folder can be written to',
    severity: 'medium',
    category,
    meaning: 'This user can add files to the folder a service runs from.',
    impact: 'If the service looks for a missing library (DLL) there, an added file could be loaded with the service’s rights.',
    verify: 'Confirm the folder permissions with `icacls "<folder>"`, and check whether the service really loads a DLL from there.',
    fix: 'Allow only administrators to write to the folder.',
    find: entriesIn(INTERESTING_SERVICES, /^\s*Possible DLL Hijacking in binary folder:/i),
  },
  {
    id: 'unquoted-service-path',
    title: 'A service path is missing quotation marks',
    severity: 'medium',
    category,
    meaning: 'The path to a service’s program contains spaces but no quotes, so Windows may try shorter paths first.',
    impact: 'It only matters if you can create a file in one of the parent folders, such as C:\\Program.exe. Usually you can’t.',
    verify: 'Run icacls on each parent folder in the path to see whether this user can write there.',
    fix: 'Put quotation marks around the service’s program path.',
    find: linesIn(INTERESTING_SERVICES, /No quotes and Space detected/i),
  },
];
