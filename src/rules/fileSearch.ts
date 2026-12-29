import { FILE_SEARCH_TITLE, REGISTRY_SEARCH_TITLE } from '../parser/ps1';
import type { Line, Scan } from '../parser/types';
import { linesIn, sectionsNamed } from './match';
import type { Evidence } from './types';

const HIT = /^Possible Password found: (.+)$/;
const NAME_HIT = /^[A-Z]:\\.* contains the word '(pass|user)'/i;

const SECRET_FORMAT = /Private Key|Age Secret|Git(?:hub|lab)|Slack|Google API|Stripe|Jenkins|Net user add|Basic Auth Credentials/i;
/** Password hashes in formats that are rarely matched by accident, unlike plain MD5 or SHA. */
const HASH_FORMAT = /^(?:Apr1 MD5|Apache SHA|Blowfish|Drupal|Linux MD5|phpbb3|sha512crypt|Wordpress)$/i;
const PASSWORD_PATTERN = /Passw|Secret|API token|Authorization/i;
/** winPEAS's AWS pattern also matches random capitals, so check for a real key prefix. */
const AWS_PATTERN = /^AWS/i;
const AWS_KEY = /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/;

/** "password = x", "DB_PASS=x" and similar, but not "passed: 3" or "bypass: on". */
const NAMED_VALUE = /(?:(?:password|passwd|passphrase|pwd)s?|(?<![a-z])pass)(?:[_-]\w{1,30}|\d{1,3})?["']?\s{0,5}[:=]\s{0,5}["']?([^\s"',;<>]{4,200})/gi;
const XML_VALUE = /<\w{0,40}password\w{0,40}>([^<]{1,200})<|key="[^"]{0,80}(?:password|pwd)[^"]{0,80}"\s{1,20}value="([^"]{1,200})"/gi;
/** Whole values that stand for "nothing here": empty words, variables, masks, numbers and lists. */
const PLACEHOLDER = /^(?:null|true|false|none|undefined|\*+|x{4,}|\$\{.*|\$\(.*|\$env:.*|\$\w*(?:pass|pwd|cred|secret)\w*|%\w+%|[[{].{0,3}|\d+\.\d+|\d{10,}|0x[\da-f]+)[)}\].]*$/i;

export function hasPasswordValue(text: string): boolean {
  const values = [...text.matchAll(NAMED_VALUE), ...text.matchAll(XML_VALUE)].map((m) => m[1] ?? m[2] ?? '');
  return values.some((value) => value.trim() !== '' && !PLACEHOLDER.test(value));
}

const INSTALLED = /\\node_modules\\|\\site-packages\\|^[A-Z]:\\(?:Windows|Program Files)/i;
const APP_DATA = /\\AppData\\|^[A-Z]:\\ProgramData\\/i;
const USER_FILE = /^[A-Z]:\\Users\\/i;

/** People's own files first, then other folders, app data and installed software. */
const placeOrder = (path: string): number =>
  INSTALLED.test(path) ? 3 : APP_DATA.test(path) ? 2 : USER_FILE.test(path) ? 0 : 1;

interface FileHits {
  readonly path: Line;
  readonly labels: readonly Line[];
  readonly likely: boolean;
}

function isLikely(pattern: string, content: readonly Line[]): boolean {
  if (AWS_PATTERN.test(pattern)) return content.some((line) => AWS_KEY.test(line.text));
  if (SECRET_FORMAT.test(pattern) || HASH_FORMAT.test(pattern)) return true;
  return PASSWORD_PATTERN.test(pattern) && content.some((line) => hasPasswordValue(line.text));
}

function readHits(lines: readonly Line[]): FileHits[] {
  const starts = lines.flatMap((line, index) => (HIT.test(line.text) ? [index] : []));
  const files = new Map<string, FileHits>();
  starts.forEach((start, i) => {
    const label = lines[start];
    const path = lines[start + 1];
    if (!label || !path) return;
    const content = lines.slice(start + 3, starts[i + 1] ?? lines.length);
    const likely = isLikely(HIT.exec(label.text)?.[1] ?? '', content);
    const known = files.get(path.text);
    files.set(path.text, {
      path: known?.path ?? path,
      labels: likely ? [...(known?.labels ?? []), label] : (known?.labels ?? []),
      likely: likely || (known?.likely ?? false),
    });
  });
  return [...files.values()];
}

const searchSections = (scan: Scan) => sectionsNamed(scan, FILE_SEARCH_TITLE).filter((section) => !section.partial);
const searchLines = (scan: Scan) => searchSections(scan).flatMap((section) => section.lines);
const isListedName = (text: string): boolean => NAME_HIT.exec(text)?.[1]?.toLowerCase() === 'pass' && !INSTALLED.test(text);

export const filesWithLikelyPasswords = (scan: Scan): Evidence[] =>
  searchSections(scan).flatMap((section) =>
    readHits(section.lines)
      .filter((file) => file.likely)
      .toSorted((a, b) => placeOrder(a.path.text) - placeOrder(b.path.text))
      .map((file) => ({ sectionTitle: section.title, lines: [file.path, ...file.labels] })));

export const countUnlikelyFiles = (scan: Scan): number =>
  searchSections(scan).flatMap((section) => readHits(section.lines)).filter((file) => !file.likely).length;

export const filesNamedLikePasswords = (scan: Scan): Evidence[] =>
  searchSections(scan).flatMap((section) =>
    section.lines
      .filter((line) => isListedName(line.text))
      .toSorted((a, b) => placeOrder(a.text) - placeOrder(b.text))
      .map((line) => ({ sectionTitle: section.title, lines: [line] })));

/** Files listed only for a name containing "user", or "pass" inside installed software. */
export const countOtherNames = (scan: Scan): number =>
  searchLines(scan).filter((line) => NAME_HIT.test(line.text) && !isListedName(line.text)).length;

export const registryPasswords = linesIn(REGISTRY_SEARCH_TITLE, /^Possible Password Found: HKEY_/);
