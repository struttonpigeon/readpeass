import { parseAnsiLine } from './ansi';
import { endsSection, isKnownPs1Title, printsOtherText, PS1_LINE_START, ps1Heading } from './ps1';
import { LINUX_CHECK_TITLES, LINUX_MAIN_TITLES, LINUX_PRINTED_TEXT, LINUX_SUB_TITLES } from '../linux/titles';
import { CHECK_TITLES, MAIN_TITLES } from './titles';
import type { Tool } from './types';

/** Whether winPEAS.exe or winPEAS.ps1 wrote the text. */
export type Layout = 'exe' | 'ps1' | 'linpeas';

/** A cleaned line and where it began in the original text. */
export interface SourceLine {
  readonly number: number;
  readonly text: string;
}

export interface Repairs {
  readonly rejoinedLines: number;
  readonly restoredHeadings: number;
  /** True when a scan was found inside text that another section printed, and so was not read. */
  readonly embeddedScan: boolean;
}

/** Separates scans added one after another, whatever section the first one ended in. */
export const MORE_OUTPUT_MARKER = '----- more output added below -----';

export interface RepairedLine extends SourceLine {
  /** True where the text starts afresh, unrelated to the line before. */
  readonly startsPart: boolean;
  readonly layout: Layout;
}

export interface RepairedText extends Repairs {
  readonly lines: readonly RepairedLine[];
}

const plain = (text: string): string => parseAnsiLine(text, null).segments.map((s) => s.text).join('');

/** "^[[1;31m" and "\x1b[1;31m" typed out as text, or "[1;31m" with its escape character lost. */
const WRITTEN_ESCAPE = /(?:\^\[|␛|\\x1b|\\e|\\033|\\u001b)(?=\[[0-9;]*m)/gi;
const ORPHAN_COLOR = /(?<!\x1b)\[(?=(?:0|3|[34]8;2;\d+;\d+;\d+|[01];(?:3[0-7]|9[0-7])(?:;\d{1,3})?|3[0-7]|9[0-7])m)/g;
const INVISIBLE = /[\u200B-\u200D\u2060\uFEFF\0]/g;

/** UTF-8 box characters that were read as Windows-1252, CP437 or CP850. */
const MOJIBAKE: readonly (readonly [RegExp, string])[] = [
  [/â•[”\u0094]/g, '╔'],
  [/â•£/g, '╣'],
  [/â•[š\u009a]/g, '╚'],
  [/â•[\u00a0 ](?=â•|\s*$)/g, '╠'],
  [/â•[\u0090\u009d]?/g, '═'],
  [/â””/g, '└'],
  [/â”€/g, '─'],
  [/(?:Γö|Ôö)ö/g, '└'],
  [/(?:Γö|Ôö)Ç/g, '─'],
  [/(?:Γò|Ôò)ö/g, '╔'],
  [/(?:Γò|Ôò)ú/g, '╣'],
  [/(?:Γò|Ôò)Ü/g, '╚'],
  [/(?:Γò|Ôò)á/g, '╠'],
  [/(?:Γò|Ôò)É/g, '═'],
];
/** DOS box bytes read as Latin-1. These are ordinary letters, so only whole heading shapes count. */
const LATIN1_HEADING = /É?Í{5,200}¹|ÌÍ{5,200}/g;
const LATIN1_BOX: Readonly<Record<string, string>> = { É: '╔', Í: '═', '¹': '╣', Ì: '╠' };
const LATIN1_NOTE = /^(\s*(?:\x1b\[[0-9;]*m)*)È(?=\s)/;

const MIN_COLOR_CODE_SHARE = 0.05;

/** A scan that lost its escapes has codes throughout; a few alone are just text winPEAS printed. */
function hasBrokenColors(lines: readonly string[]): boolean {
  const coded = lines.filter((line) => line.search(WRITTEN_ESCAPE) !== -1 || line.search(ORPHAN_COLOR) !== -1).length;
  return coded > lines.length * MIN_COLOR_CODE_SHARE;
}

function repairCharacters(text: string, repairColors: boolean): string {
  const visible = text.replace(INVISIBLE, '');
  const withColors = repairColors ? visible.replace(WRITTEN_ESCAPE, '\x1b').replace(ORPHAN_COLOR, '\x1b[') : visible;
  return MOJIBAKE.reduce((result, [pattern, box]) => result.replace(pattern, box), withColors)
    .replace(LATIN1_HEADING, (run) => run.replace(/./g, (char) => LATIN1_BOX[char] ?? char))
    .replace(LATIN1_NOTE, '$1╚')
    .replace(/\u00a0/g, ' ')
    .trimEnd();
}

const titleKey = (title: string): string => title.toLowerCase().replace(/[^a-z0-9]/g, '');
const byKey = (titles: readonly string[]) => new Map(titles.map((title) => [titleKey(title), title]));

interface KnownTitles {
  readonly main: ReadonlyMap<string, string>;
  readonly checks: ReadonlyMap<string, string>;
  /** linPEAS has a third level, printed as "══╣". */
  readonly subs: ReadonlyMap<string, string>;
}
const WINDOWS_TITLES: KnownTitles = { main: byKey(MAIN_TITLES), checks: byKey(CHECK_TITLES), subs: new Map() };
const LINUX_TITLES: KnownTitles = {
  main: byKey(LINUX_MAIN_TITLES), checks: byKey(LINUX_CHECK_TITLES), subs: byKey(LINUX_SUB_TITLES),
};

const INTACT_SUB_HEADING = /^══╣/;
const INTACT_HEADING = /^\s*(?:═{5,}╣|╔═+╣)/;
const SYMBOLS_THEN_TEXT = /^([^\p{L}\p{N}]*)(.*)$/u;
const HEADING_IDS = /\((T\d{4}[^)]*)\)/;
/** Symbols that consoles substitute for characters they can't show. */
const SUBSTITUTE_RUN = /([?=+_\uFFFD═─])\1{7}/;
const MIN_HEADING_SYMBOLS = 3;
const SUB_HEADING_SYMBOLS = 3;
const MAX_HEADING_LENGTH = 250;
/** A title this long, alone on its line, is a heading even with every symbol gone. */
const MIN_BARE_TITLE_WORDS = 3;

/** Rebuilds a heading whose box characters were lost, or returns null for any other line. */
function restoreHeading(line: string, titles: KnownTitles = WINDOWS_TITLES, allowBare = true): string | null {
  if (line.length > MAX_HEADING_LENGTH || INTACT_HEADING.test(line) || ps1Heading(line)) return null;
  const hasSubs = titles.subs.size > 0;
  if (hasSubs && INTACT_SUB_HEADING.test(line)) return null;
  const [, prefix = '', rest = ''] = SYMBOLS_THEN_TEXT.exec(line) ?? [];
  const symbolCount = prefix.replace(/\s/g, '').length;
  const ids = HEADING_IDS.exec(rest)?.[1];
  const title = rest.replace(HEADING_IDS, '').replace(/[?=+_\uFFFD═─╠¦|\s]+$/, '');
  if (!title) return null;
  const key = titleKey(title);
  const mainTitle = titles.main.get(key);
  const subTitle = titles.subs.get(key);
  const known = mainTitle ?? titles.checks.get(key) ?? subTitle;
  const isUnknownSub = hasSubs && !known && ids !== undefined && symbolCount === SUB_HEADING_SYMBOLS;
  const isBareTitle = allowBare && title === known && (mainTitle !== undefined || title.split(' ').length >= MIN_BARE_TITLE_WORDS);
  const accepted = known
    ? ids !== undefined || symbolCount >= MIN_HEADING_SYMBOLS || isBareTitle
    : SUBSTITUTE_RUN.test(prefix) || isUnknownSub;
  if (!accepted) return null;
  const label = ids ? `${known ?? title} (${ids})` : (known ?? title);
  if (mainTitle) return `═════╣ ${label} ╠═════`;
  return subTitle || isUnknownSub ? `══╣ ${label}` : `╔═════╣ ${label}`;
}

const isSeparator = (text: string): boolean => /^\s*[=═]{5,}\s*$/.test(text);
const isIndented = (text: string): boolean => text.startsWith('  ');

const POWERSHELL_PROMPT = /^\s?(?:\*Evil-WinRM\*\s+)?PS [A-Z]:\\[^>]*>/i;
const CMD_PROMPT = /^[A-Z]:\\(?:[^<>|":*?]{0,300}[^<>|":*?\s])?>/i;
/** "C:\tools\a.exe -x>out" is a command with redirected output, not a prompt. */
const PROGRAM = /^[^>]*\.(?:exe|bat|cmd|ps1)\b/i;
/** "bob@host:~$", optionally after a virtual environment name, or "bash-5.1$". */
const UNIX_PROMPT = /^(?:\([\w.-]{1,40}\)\s*)?(?:[\w.-]{1,40}@[\w.-]{1,60}:[^\s$#]{0,200}|(?:ba|z|da)?sh-\d[\d.]*)[$#](?:\s|$)/;
export const isUnixPrompt = (text: string): boolean => UNIX_PROMPT.test(text);
export const isShellPrompt = (text: string): boolean =>
  POWERSHELL_PROMPT.test(text) || (CMD_PROMPT.test(text) && !PROGRAM.test(text));

const MIN_WRAP_WIDTH = 60;
const MAX_WRAP_WIDTH = 400;
const MIN_FULL_LINES = 3;
const MIN_CONTINUED_SHARE = 0.6;
const MAX_LONGER_SHARE = 0.01;
const MIN_UNINDENTED_FULL_LINES = 5;

interface WrapEvidence {
  /** How many lines must end at exactly the same column. */
  readonly minFull: number;
  /** How many lines may pass it. */
  readonly maxLonger: number;
}

/**
 * Finds the window width at which a terminal chopped long lines: several lines end at
 * exactly that column, almost none pass it, and what follows lacks winPEAS's indent.
 */
function detectWrapWidth(texts: readonly string[], { minFull, maxLonger }: WrapEvidence): number | null {
  const countByWidth = new Map<number, { full: number; continued: number }>();
  texts.forEach((text, index) => {
    if (text.length < MIN_WRAP_WIDTH || isSeparator(text)) return;
    const next = texts[index + 1] ?? '';
    const { full, continued } = countByWidth.get(text.length) ?? { full: 0, continued: 0 };
    countByWidth.set(text.length, { full: full + 1, continued: continued + (next && !isIndented(next) ? 1 : 0) });
  });
  let longer = 0;
  for (const [width, { full, continued }] of [...countByWidth].toSorted((a, b) => b[0] - a[0])) {
    if (longer > maxLonger) return null;
    if (width <= MAX_WRAP_WIDTH && full >= minFull && continued / full >= MIN_CONTINUED_SHARE) return width;
    longer += full;
  }
  return null;
}

/** linPEAS lines that begin a new result: box symbols, file listings, paths and "name:" labels. */
const LINUX_LINE_START = /^(?:[═╔╚?=+>└-]|[dlsbcp-][rwxsStT-]{9}|\/|\[|uid=|[A-Z][\w .&-]{1,40}: )/;
const STARTS_NEW: Readonly<Record<Layout, (text: string) => boolean>> = {
  exe: (text) => isShellPrompt(text) || INTACT_HEADING.test(text) || restoreHeading(text) !== null,
  ps1: (text) => isShellPrompt(text) || PS1_LINE_START.test(text),
  linpeas: (text) => LINUX_LINE_START.test(text) || isUnixPrompt(text) || restoreHeading(text, LINUX_TITLES) !== null,
};

function rejoinWrapped(lines: readonly SourceLine[], layout: Layout): SourceLine[] {
  const texts = lines.map((line) => plain(line.text));
  // linPEAS doesn't indent its results, so it takes more evidence to call a line wrapped.
  const width = detectWrapWidth(texts, layout === 'linpeas'
    ? { minFull: MIN_UNINDENTED_FULL_LINES, maxLonger: 1 }
    : { minFull: MIN_FULL_LINES, maxLonger: Math.max(1, texts.length * MAX_LONGER_SHARE) });
  if (width === null) return [...lines];
  const joined: SourceLine[] = [];
  lines.forEach((line, index) => {
    const text = texts[index] ?? '';
    const previousLength = texts[index - 1]?.length;
    // One column short means the wrap fell on a space that the copy dropped.
    const gap = previousLength === width ? '' : previousLength === width - 1 ? ' ' : null;
    const startsNew = !text || isIndented(text) || STARTS_NEW[layout](text);
    const last = joined.at(-1);
    if (last && gap !== null && !startsNew) joined[joined.length - 1] = { ...last, text: last.text + gap + line.text };
    else joined.push(line);
  });
  return joined;
}

const MIN_DOUBLE_SPACED_LINES = 10;
const MAX_ADJACENT_SHARE = 0.05;

/** Some shells put a blank line after every line, which would split entries apart. */
function removeDoubleSpacing(lines: readonly SourceLine[]): SourceLine[] {
  const blank = lines.map((line) => plain(line.text).trim() === '');
  const filled = blank.filter((isBlank) => !isBlank).length;
  const adjacent = blank.filter((isBlank, index) => index > 0 && !isBlank && !blank[index - 1]).length;
  if (filled < MIN_DOUBLE_SPACED_LINES || adjacent > filled * MAX_ADJACENT_SHARE) return [...lines];
  return lines.filter((_, index) => !blank[index] || (index > 0 && blank[index - 1]));
}

const restoredKey = (line: string): string => titleKey((restoreHeading(line) ?? '').replace(HEADING_IDS, ''));
const isExeHeading = (line: string): boolean =>
  /^[^\s>]/.test(line)
  && (INTACT_HEADING.test(line)
    || WINDOWS_TITLES.checks.has(restoredKey(line)) || WINDOWS_TITLES.main.has(restoredKey(line)));

interface Stretch {
  readonly layout: Layout;
  readonly lines: readonly SourceLine[];
}

interface Split {
  readonly stretches: readonly Stretch[];
  readonly embeddedScan: boolean;
}

const wholeText = (layout: Layout, lines: readonly SourceLine[]): Split =>
  ({ stretches: [{ layout, lines }], embeddedScan: false });

/** Splits text into stretches written by the same version of winPEAS. */
function splitByLayout(lines: readonly SourceLine[]): Split {
  const texts = lines.map((line) => plain(line.text));
  const ps1Titles = texts.map(ps1Heading);
  if (!ps1Titles.some((title) => title !== null)) return wholeText('exe', lines);
  const exeHeadings = texts.map(isExeHeading);
  if (!exeHeadings.includes(true)) return wholeText('ps1', lines);

  const isPs1Start = (index: number): boolean => isKnownPs1Title(ps1Titles[index] ?? '');
  const firstKnown = lines.findIndex((_, index) => exeHeadings[index] || isPs1Start(index));
  const stretches: { layout: Layout; lines: SourceLine[] }[] = [{ layout: isPs1Start(firstKnown) ? 'ps1' : 'exe', lines: [] }];
  let title = '';
  let embeddedScan = false;
  lines.forEach((line, index) => {
    const layout = stretches.at(-1)?.layout;
    // A clipboard or searched file may quote another scan. Reading it would show its secrets.
    const isQuoted = layout === 'ps1' && printsOtherText(title);
    embeddedScan ||= isQuoted && exeHeadings[index] === true;
    if (layout === 'ps1' && exeHeadings[index] && !isQuoted) stretches.push({ layout: 'exe', lines: [] });
    else if (layout === 'exe' && isPs1Start(index)) stretches.push({ layout: 'ps1', lines: [] });
    const nextTitle = ps1Titles[index];
    if (stretches.at(-1)?.layout === 'exe') title = '';
    else if (nextTitle && endsSection(title, nextTitle)) title = nextTitle;
    stretches.at(-1)?.lines.push(line);
  });
  return { stretches, embeddedScan };
}

interface RepairedPart {
  readonly lines: readonly RepairedLine[];
  readonly repairs: Repairs;
}

/** Rebuilds damaged headings, except lines inside printed text that only repeat a title. */
function restoreHeadings(layout: Layout, lines: readonly SourceLine[]): (string | null)[] {
  if (layout === 'ps1') return lines.map(() => null);
  if (layout === 'exe') return lines.map((line) => restoreHeading(plain(line.text)));
  let title = '';
  return lines.map((line) => {
    const text = plain(line.text);
    const heading = restoreHeading(text, LINUX_TITLES, !LINUX_PRINTED_TEXT.test(title));
    title = /^\s*(?:═+╣|╔═+╣)\s*(.*)$/.exec(heading ?? text)?.[1] ?? title;
    return heading;
  });
}

function repairPart(raw: readonly SourceLine[], tool: Tool): RepairedPart {
  const repairColors = hasBrokenColors(raw.map((line) => line.text));
  const spaced = removeDoubleSpacing(raw.map((line) => ({ ...line, text: repairCharacters(line.text, repairColors) })));
  const { stretches, embeddedScan } = tool === 'linpeas' ? wholeText('linpeas', spaced) : splitByLayout(spaced);
  const restored = stretches.flatMap(({ layout, lines }) => {
    const joined = rejoinWrapped(lines, layout);
    const headings = restoreHeadings(layout, joined);
    return joined.map((line, index) => ({ line, layout, heading: headings[index] ?? null }));
  });
  return {
    lines: restored.map(({ line, layout, heading }, index) =>
      ({ ...line, layout, startsPart: index === 0, text: heading ?? line.text })),
    repairs: {
      rejoinedLines: spaced.length - restored.length,
      restoredHeadings: restored.filter(({ heading }) => heading !== null).length,
      embeddedScan,
    },
  };
}

function splitAtMarkers(lines: readonly SourceLine[]): SourceLine[][] {
  const markers = lines.flatMap((line, index) => (line.text.trim() === MORE_OUTPUT_MARKER ? [index] : []));
  return [-1, ...markers]
    .map((marker, i) => lines.slice(marker + 1, markers[i] ?? lines.length))
    .filter((part) => part.some((line) => line.text.trim() !== ''));
}

/** Undoes common damage from copying winPEAS output out of a terminal or remote shell. */
export function repairText(text: string, tool: Tool = 'winpeas'): RepairedText {
  const raw = text.replace(/\r+\n/g, '\n').split(/[\n\r]/).map((line, index) => ({ number: index + 1, text: line }));
  const parts = splitAtMarkers(raw).map((part) => repairPart(part, tool));
  return {
    lines: parts.flatMap((part) => part.lines),
    rejoinedLines: parts.reduce((total, { repairs }) => total + repairs.rejoinedLines, 0),
    restoredHeadings: parts.reduce((total, { repairs }) => total + repairs.restoredHeadings, 0),
    embeddedScan: parts.some(({ repairs }) => repairs.embeddedScan),
  };
}
