import { PS1_TITLES } from './titles';

/** Support for the layout of winPEAS.ps1, which differs from winPEAS.exe throughout. */

const HEADING = /^={5,}\s?\|\|\s*(.+?)\s*(?:\|\|\s?=+)?$/;
const MAX_HEADING_LENGTH = 1500;

/** Its headings are one flat list, so groups start at these titles. */
const GROUP_STARTS: readonly (readonly [RegExp, string])[] = [
  [/^SYSTEM INFORMATION/i, 'System'],
  [/^REGISTRY SETTINGS CHECK/i, 'Security settings'],
  [/^RUNNING PROCESSES/i, 'Programs and services'],
  [/^NETWORK INFORMATION/i, 'Network'],
  [/^USER INFO/i, 'Users'],
  [/^Cloud Credentials Check/i, 'Saved passwords'],
  [/^Password Check in Files/i, 'File and registry search'],
];

export const ps1Heading = (line: string): string | null =>
  (line.startsWith('=====') && line.length <= MAX_HEADING_LENGTH ? HEADING.exec(line)?.[1] : undefined) ?? null;

export const isKnownPs1Title = (title: string): boolean => PS1_TITLES.some((known) => title.startsWith(known));

export const ps1Group = (title: string): string | null =>
  GROUP_STARTS.find(([pattern]) => pattern.test(title))?.[1] ?? null;

/** Lines that begin a new result, and so never continue a wrapped one. */
export const PS1_LINE_START = /^(?:Identity |Possible |Unquoted |Read Access |[A-Z][A-Za-z ]{1,30}\s*: |[A-Z]:\\|=)/;

export const FILE_SEARCH_TITLE = /^(Looking through each drive|Password Check)/i;
export const REGISTRY_SEARCH_TITLE = /^Registry Password Check/i;

/**
 * Sections that print text from elsewhere, with the headings that can really follow them.
 * Nothing inside may be read as a heading or a prompt, or it could hide what comes next.
 */
const PRINTED_TEXT: readonly (readonly [RegExp, RegExp])[] = [
  [FILE_SEARCH_TITLE, /^(Registry Password Check|SYSTEM INFORMATION|Looking through each drive|Password Check)/i],
  [REGISTRY_SEARCH_TITLE, /^SYSTEM INFORMATION/i],
  [/^ClipBoard text/i, /^(Unattended Files Check|SYSTEM INFORMATION)/i],
  [/^PowerShell History/i, /^(ENVIRONMENT VARIABLES|SYSTEM INFORMATION)/i],
];

export const printsOtherText = (title: string): boolean => PRINTED_TEXT.some(([pattern]) => pattern.test(title));

export const endsSection = (currentTitle: string, title: string): boolean =>
  PRINTED_TEXT.find(([pattern]) => pattern.test(currentTitle))?.[1].test(title) ?? true;

const SEARCHED_FILE = String.raw`[A-Z]:\\[^=:"'<>|]{1,400}\.(?:xml|txt|conf|config|cfg|ini|y\w{0,2}ml|log|bak|xls[xm]?)`;
/** Results winPEAS words itself, apart from the pattern matches. */
export const OTHER_FILE_RESULT = new RegExp(
  String.raw`^(?:Possible MCaffee Site List Found: |Pattern: '(?:user|pass)' found in )${SEARCHED_FILE}$`, 'i',
);
/** Lines winPEAS itself writes; everything else here is file content. */
export const FILE_SEARCH_LABEL = new RegExp(
  String.raw`^(?:Possible Password found: [\w &(),./-]{1,120}|[\w &(),./-]{1,120} triggered|${SEARCHED_FILE})$|^[A-Z]:\\.{1,400} contains the word '(?:pass|user)'|${OTHER_FILE_RESULT.source}`, 'i',
);

/** Environment variables whose whole value should be hidden. */
export const SECRET_VARIABLE = /^\S{0,80}(?:PASS|PWD|SECRET|TOKEN|KEY|CRED|CONN|DSN|DATABASE_URL)\S{0,80}(?=\s)/i;
