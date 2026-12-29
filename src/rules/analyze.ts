import { allSections } from '../parser/parse';
import { FILE_SEARCH_TITLE, OTHER_FILE_RESULT, printsOtherText } from '../parser/ps1';
import type { Line, Scan, Section } from '../parser/types';
import { isAlert, isRed } from '../parser/types';
import { countPasswordLines, SAFE_WORDING } from '../linux/find';
import { EXPECTED_CAPABILITY, LINUX_RULES } from '../linux/rules';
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

/** linPEAS marks normal things red here, such as what root's own processes can do. */
const NOISY_LINUX_SECTIONS = /^(?:Virtual\/overlay|Forwarding|Potential local forwarders|Basic information|PATH$)/i;
const PROCESS_CAPABILITY = /^\s*Cap(?:Inh|Prm|Eff|Bnd|Amb):/;
const LINUX_NOTABLE = /review candidate|\bis writable\b|You (?:can write|have write privileges)|Vulnerable to CVE-|^VULNERABLE\b/i;

const isLinuxNotable = (line: Line, title: string): boolean =>
  !NOISY_LINUX_SECTIONS.test(title) && !PROCESS_CAPABILITY.test(line.text) && !EXPECTED_CAPABILITY.test(line.text) && !SAFE_WORDING.test(line.text) && (isAlert(line) || LINUX_NOTABLE.test(line.text));

function isNotable(line: Line, section: Section, scan: Scan): boolean {
  if (section.layout === 'linpeas') return isLinuxNotable(line, section.title);
  if (section.layout === 'ps1') return isPs1Notable(line, section.title, scan);
  return scan.hasColor ? isRed(line) : NOTABLE.test(line.text) && !ALL_CLEAR.test(line.text);
}

const explainedLines = (findings: readonly Finding[]): ReadonlySet<number> =>
  new Set(findings.flatMap((f) => f.evidence.flatMap((e) => e.lines.map((l) => l.number))));

/** Notes are links and hints, but linPEAS can highlight those too. */
const linesToReview = ({ layout, lines, notes }: Section): readonly Line[] =>
  (layout === 'linpeas' ? [...lines, ...notes.filter(isAlert)] : lines);

function findUnexplained(scan: Scan, explained: ReadonlySet<number>): ReviewGroup[] {
  return allSections(scan.sections)
    .map((section) => ({
      sectionTitle: section.title,
      lines: linesToReview(section).filter((line) => isNotable(line, section, scan) && !explained.has(line.number)),
    }))
    .filter((group) => group.lines.length > 0);
}

const NOTHING_OMITTED: Report['omitted'] = {
  administratorAccess: 0, ownFiles: 0, unlikelyFiles: 0, otherNames: 0, redLines: 0, alertLines: 0, passwordLines: 0,
};

function countLinuxOmitted(scan: Scan, listed: ReadonlySet<number>): Report['omitted'] {
  const red = allSections(scan.sections).flatMap((section) => section.lines)
    .filter((line) => isRed(line) && !listed.has(line.number));
  const alerts = red.filter(isAlert).length;
  const reportedPasswords = LINUX_RULES.filter((r) => /password|history/.test(r.id)).flatMap((r) => r.find(scan)).length;
  return { ...NOTHING_OMITTED, redLines: red.length - alerts, alertLines: alerts, passwordLines: Math.max(0, countPasswordLines(scan) - reportedPasswords) };
}

function countOmitted(scan: Scan, explained: ReadonlySet<number>): Report['omitted'] {
  const access = allSections(scan.sections)
    .filter((section) => section.layout === 'ps1' && !printsOtherText(section.title))
    .flatMap((section) => section.lines)
    .filter((line) => !explained.has(line.number))
    .map((line) => classifyAccess(line.text, scan));
  return {
    ...NOTHING_OMITTED,
    administratorAccess: access.filter((kind) => kind === 'administrators').length,
    ownFiles: access.filter((kind) => kind === 'own-files').length,
    unlikelyFiles: countUnlikelyFiles(scan),
    otherNames: countOtherNames(scan),
  };
}

export function analyze(scan: Scan): Report {
  const isLinux = scan.tool === 'linpeas';
  const findings = (isLinux ? LINUX_RULES : RULES).map((rule) => toFinding(rule, scan))
    .filter((finding) => finding !== null)
    .toSorted((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  const explained = explainedLines(findings);
  const review = findUnexplained(scan, explained);
  const listed = new Set([...explained, ...review.flatMap((group) => group.lines.map((line) => line.number))]);
  return { scan, findings, review, omitted: isLinux ? countLinuxOmitted(scan, listed) : countOmitted(scan, explained) };
}
