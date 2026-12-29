import type { Line, Scan } from '../parser/types';
import { sectionsNamed } from './match';
import type { Evidence } from './types';

const PERMISSION = /^Identity (.+?) has '(?:FullControl|Write|Modify)' perms for (.+)$/;
const OWNERSHIP = /^(.+?) has ownership of (.+)$/;
/** Accounts that are meant to control the system. */
const ADMINISTRATORS = /BUILTIN\\Administrators|NT AUTHORITY\\SYSTEM|NT SERVICE\\TrustedInstaller|CREATOR OWNER|[^\s\\]{1,64}\\(?:Domain|Enterprise) Admins/gi;

const escapeRegExp = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

const readAccess = (text: string): readonly string[] => PERMISSION.exec(text) ?? OWNERSHIP.exec(text) ?? [];
const accessTarget = (text: string): string => readAccess(text)[2] ?? '';

/** "own-files" is the current user's access to their own profile, which everyone has. */
export type Access = 'administrators' | 'own-files' | 'notable';

/** Reads a winPEAS.ps1 permission line, or returns null for any other line. */
export function classifyAccess(text: string, scan: Scan): Access | null {
  const [, identity = '', target = ''] = readAccess(text);
  if (!target) return null;
  // One line can name several accounts, so see who is left once the expected ones are gone.
  const others = identity.replace(ADMINISTRATORS, '').trim();
  if (others === '') return 'administrators';
  const user = scan.host.user?.split('\\').at(-1)?.trim();
  if (!user) return 'notable';
  const ownAccount = new RegExp(String.raw`[^\s\\]{1,64}\\${escapeRegExp(user)}(?=\s|$)`, 'gi');
  if (others.replace(ownAccount, '').trim() !== '') return 'notable';
  const ownProfile = new RegExp(String.raw`\\(?:Users|Documents and Settings)\\${escapeRegExp(user)}(?:\\|$)`, 'i');
  return ownProfile.test(target) ? 'own-files' : 'notable';
}

const SERVICE_LABEL = / found with permissions issue:$/;

interface AccessOptions {
  /** Set for things that run as another account, where the user's own files matter too. */
  readonly includeOwnFiles?: boolean;
}

/** Permission lines worth reporting, grouped by the file or key they apply to. */
export const accessIn = (title: RegExp, { includeOwnFiles = false }: AccessOptions = {}) => (scan: Scan): Evidence[] =>
  sectionsNamed(scan, title).filter((section) => !section.partial).flatMap((section) => {
    const byTarget = new Map<string, Map<string, Line>>();
    section.lines.forEach((line, index) => {
      const access = classifyAccess(line.text, scan);
      if (access !== 'notable' && !(includeOwnFiles && access === 'own-files')) return;
      const target = accessTarget(line.text).toLowerCase();
      const known = byTarget.get(target) ?? new Map<string, Line>();
      const label = section.lines[index - 1];
      if (known.size === 0 && label && SERVICE_LABEL.test(label.text)) known.set(label.text, label);
      if (!known.has(line.text)) known.set(line.text, line);
      byTarget.set(target, known);
    });
    return [...byTarget.values()].map((lines) => ({ sectionTitle: section.title, lines: [...lines.values()] }));
  });
