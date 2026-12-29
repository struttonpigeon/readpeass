import { allSections } from '../parser/parse';
import { FILE_SEARCH_TITLE, OTHER_FILE_RESULT, printsOtherText } from '../parser/ps1';
import type { Line, Scan, Section } from '../parser/types';
import { isRed } from '../parser/types';
import { classifyAccess } from './access';
import { countOtherNames, countUnlikelyFiles } from './fileSearch';
import { sectionsNamed, withoutPartial } from './match';
import { passwordRules } from './passwords';
import { programRules } from './programs';
import { PS1_FINDERS, ps1Rules } from './ps1';
import { serviceRules } from './services';
import { systemRules } from './system';
import type { Finding, Report, ReviewGroup, Rule } from './types';
import { SEVERITIES } from './types';
import { userRules } from './users';

/** Order within a severity is the order shown, so more direct findings come first. */
export const RULES: readonly Rule[] = [
  ...passwordRules, ...serviceRules, ...userRules, ...programRules, ...systemRules, ...ps1Rules,
];

const HTTPS_LINK = /https:\/\/[^\s"'<>]+/g;
const unique = <T>(values: readonly T[]): T[] => [...new Set(values)];
const escapeRegExp = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Lines from whoami are distinctive enough to trust without a heading. */
const WHOAMI_RULES = new Set(['token-privileges', 'powerful-group', 'filtered-admin']);

function toFinding({ find, ...details }: Rule, scan: Scan): Finding | null {
  const evidence = [
    ...find(details.needsHeading ? withoutPartial(scan) : scan),
    ...(PS1_FINDERS[details.id]?.(WHOAMI_RULES.has(details.id) ? scan : withoutPartial(scan)) ?? []),
  ];
  if (evidence.length === 0) return null;
  const headed = withoutPartial(scan);
  const sections = unique(evidence.map((item) => item.sectionTitle))
    .flatMap((title) => sectionsNamed(headed, new RegExp(`^${escapeRegExp(title)}$`)));
  return {
    ...details,
    evidence,
    links: unique(sections.flatMap((s) => s.notes.flatMap((note) => note.text.match(HTTPS_LINK) ?? []))),
    mitre: unique(sections.flatMap((s) => s.mitre)),
  };
}

/** Terminal copies lose colour, so fall back to wording winPEAS uses for its red lines. */
const NOTABLE = /\[!\]|\[Allow:|\bpossible\b|looks like you can|vulnerable|\bcandidate\b|plaintext|credential|passw(or)?d\s*[:=]\s*\S|is not enabled|disabled\./i;
const ALL_CLEAR = /^\s*\[-\]|^\s*(no|none|not)\b|not vulnerable|not confirmed|does not prove|\bWarning:/i;

/** The forms winPEAS.ps1 uses for results that deserve a look. */
const PS1_NOTABLE = /^\[!\]|^(?!Unquoted).* (?:found|exists)!$|found at:? |^Sticky Notes database found|keys found\. Try|permits or weakens|AlwaysInstallElevated = 1|broad trustees/i;
/** Results that only stand out in their own section. */
const PS1_NOTABLE_IN: readonly (readonly [RegExp, RegExp])[] = [
  [/^Group Policy Password Check/i, /\b(?:Groups|Services|Scheduledtasks|DataSources|Printers|Drives)\.xml\b/i],
  [/^SMB SHARES/i, /^(?!BUILTIN\\Administrators|NT AUTHORITY\\SYSTEM).+ has \w+ to (?!IPC\$)./i],
  [/^Additonal Winlogon Credentials/i, /\S/],
  [FILE_SEARCH_TITLE, OTHER_FILE_RESULT],
];

function isPs1Notable({ text }: Line, title: string, scan: Scan): boolean {
  if (PS1_NOTABLE_IN.some(([section, pattern]) => section.test(title) && pattern.test(text))) return true;
  if (printsOtherText(title)) return false;
  return classifyAccess(text, scan) === 'notable' || (PS1_NOTABLE.test(text) && !ALL_CLEAR.test(text));
}

function isNotable(line: Line, section: Section, scan: Scan): boolean {
  if (section.layout === 'ps1') return isPs1Notable(line, section.title, scan);
  return scan.hasColor ? isRed(line) : NOTABLE.test(line.text) && !ALL_CLEAR.test(line.text);
}

const explainedLines = (findings: readonly Finding[]): ReadonlySet<number> =>
  new Set(findings.flatMap((f) => f.evidence.flatMap((e) => e.lines.map((l) => l.number))));

function findUnexplained(scan: Scan, explained: ReadonlySet<number>): ReviewGroup[] {
  return allSections(scan.sections)
    .map((section) => ({
      sectionTitle: section.title,
      lines: section.lines.filter((line) => isNotable(line, section, scan) && !explained.has(line.number)),
    }))
    .filter((group) => group.lines.length > 0);
}

function countOmitted(scan: Scan, explained: ReadonlySet<number>): Report['omitted'] {
  const access = allSections(scan.sections)
    .filter((section) => section.layout === 'ps1' && !printsOtherText(section.title))
    .flatMap((section) => section.lines)
    .filter((line) => !explained.has(line.number))
    .map((line) => classifyAccess(line.text, scan));
  return {
    administratorAccess: access.filter((kind) => kind === 'administrators').length,
    ownFiles: access.filter((kind) => kind === 'own-files').length,
    unlikelyFiles: countUnlikelyFiles(scan),
    otherNames: countOtherNames(scan),
  };
}

export function analyze(scan: Scan): Report {
  const findings = RULES.map((rule) => toFinding(rule, scan))
    .filter((finding) => finding !== null)
    .toSorted((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  const explained = explainedLines(findings);
  return { scan, findings, review: findUnexplained(scan, explained), omitted: countOmitted(scan, explained) };
}
