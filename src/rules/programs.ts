import { isRed } from '../parser/types';
import type { Line } from '../parser/types';
import { entriesIn, linesIn } from './match';
import type { Rule } from './types';

const category = 'Programs';

/** Everyone can edit their own HKCU autoruns; winPEAS itself calls that normal. */
const isNotOwnAutorun = (block: readonly Line[]): boolean =>
  !block.some((line) => /^\s*RegPath:\s*(HKCU|HKEY_CURRENT_USER)/i.test(line.text));

export const programRules: readonly Rule[] = [
  {
    id: 'autorun-writable',
    title: 'A program that starts at sign-in can be changed',
    severity: 'high',
    category,
    meaning: 'This user can change a program, folder or setting that runs automatically when someone signs in.',
    impact: 'If an administrator signs in, the changed program would run with their rights.',
    verify: 'Check the permissions with `icacls "<path>"`, and whether administrators sign in to this machine.',
    fix: 'Allow only administrators to write to the program, its folder and its registry key.',
    find: entriesIn(/^Autorun Applications/i, /^\s*(FolderPerms|FilePerms|RegPerms|File):\s*\S/i,
      (block) => isNotOwnAutorun(block) && block.some((l) => /^\s*(Folder|File|Reg)Perms:\s*\S/i.test(l.text))),
  },
  {
    id: 'scheduled-task-writable',
    title: 'A scheduled task’s program can be changed',
    severity: 'high',
    category,
    meaning: 'This user can write to a program or folder used by a scheduled task.',
    impact: 'The task would run the changed program using the task’s account, which may be more powerful.',
    verify: 'Check “Run As User” for the task: `schtasks /query /tn "<task>" /v /fo list`',
    fix: 'Allow only administrators to write to the program and its folder.',
    find: entriesIn(/^Scheduled Applications/i, /^\s*(Principal:|Permissions (file|parent directory) \(current user\):\s*\S|Permissions file:\s*\S)/i,
      (block) => block.some((l) => /^\s*Permissions (file|parent directory).*:\s*\S/i.test(l.text))),
  },
  {
    id: 'path-folder',
    title: 'A folder Windows searches for programs can be written to',
    severity: 'medium',
    category,
    meaning: 'A folder on the system PATH allows this user to add files. Windows looks there when it can’t find a program or library.',
    impact: 'A more powerful program that looks for a missing library (DLL) could load one added there.',
    verify: 'Confirm with `icacls "<folder>"`. You also need a privileged program that looks for a missing file.',
    fix: 'Remove write access for ordinary users, or take the folder off the system PATH.',
    find: linesIn(/^Checking write permissions in PATH folders/i, /\(DLL Hijacking\)\s/i),
  },
  {
    id: 'writable-executable',
    title: 'Program files can be changed by this user',
    severity: 'medium',
    category,
    meaning: 'This user may be able to change programs or scripts outside their own folder.',
    impact: 'It matters if an administrator, service or scheduled task runs one of them.',
    verify: 'Confirm access with `icacls "<path>"`, then find out who runs the file.',
    fix: 'Allow only administrators to write to shared programs and scripts.',
    // Files in the user's own profile are printed uncoloured, so red is what matters here.
    find: linesIn(/^Executable file write-ACL candidates/i, /^\s*File Permissions "/i, (line, scan) => !scan.hasColor || isRed(line)),
  },
];
