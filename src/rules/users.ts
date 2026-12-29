import { linesIn } from './match';
import type { Rule } from './types';

const category = 'Users';
const POWERFUL_PRIVILEGES = 'SeImpersonate|SeAssignPrimaryToken|SeDebug|SeBackup|SeRestore|SeTakeOwnership|SeLoadDriver|SeTcb|SeCreateToken|SeManageVolume';
const POWERFUL_GROUPS = 'Backup Operators|Server Operators|Account Operators|Print Operators|DnsAdmins|Hyper-V Administrators|Domain Admins|Enterprise Admins|Group Policy Creator Owners';

export const userRules: readonly Rule[] = [
  {
    id: 'token-privileges',
    title: 'This user holds a powerful privilege',
    severity: 'high',
    category,
    meaning: 'Windows gave this session a special right that ordinary users don’t have.',
    impact: 'Several of these rights can lead to full system control. “DISABLED” only means switched off right now: a program holding the right can turn it on.',
    verify: 'List this session’s privileges: `whoami /priv`. They are normal if you are already running as an administrator.',
    fix: 'Remove the privilege from accounts that don’t need it, in Local Security Policy under User Rights Assignment.',
    find: linesIn(/^Current (process )?token privileges/i, new RegExp(String.raw`^\s*(${POWERFUL_PRIVILEGES})(Privilege)?:\s`, 'i')),
  },
  {
    id: 'powerful-group',
    title: 'This user is in a powerful group',
    severity: 'high',
    category,
    meaning: 'The current user belongs to a built-in group with extra rights.',
    impact: 'Members of these groups can often reach administrator-level access on this machine or the domain.',
    verify: 'List this user’s groups: `whoami /groups`',
    fix: 'Remove the user from the group unless their job requires it.',
    find: linesIn(/^Users$/i, new RegExp(String.raw`^\s*Current groups:.*\b(${POWERFUL_GROUPS})\b`, 'i')),
  },
  {
    id: 'filtered-admin',
    title: 'This user is an administrator held back by UAC',
    severity: 'medium',
    category,
    meaning: 'The account is a local administrator, but this session is running with limited rights.',
    impact: 'Full rights are one User Account Control prompt away, which is less of a barrier than a separate admin account.',
    verify: 'Check for Administrators marked “deny only”: `whoami /groups`',
    fix: 'Use a standard account for daily work and a separate one for administration.',
    find: linesIn(/^Current process token privileges/i, /Confirmed medium, limited local administrator token/i),
  },
];
