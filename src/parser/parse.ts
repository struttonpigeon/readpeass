import { parseAnsiLine } from './ansi';
import { markPrivateKeys } from './keys';
import { endsSection, printsOtherText, ps1Group, ps1Heading, SECRET_VARIABLE } from './ps1';
import { isShellPrompt, repairText } from './repair';
import type { Layout, RepairedLine } from './repair';
import { buildLinuxSections, readLinuxHost } from '../linux/sections';
import type { Color, Host, Line, Scan, Section, Tool } from './types';

const MAIN_HEADING = /^\s*═{5,}╣([^╠]*)╠═*\s*$/;
const HEADING = /^\s*╔═+╣(.*)$/;
const LINUX_SUB_HEADING = /^══╣/;
const NOTE = /^\s*╚\s?/;
/** A note whose "╚" became another symbol; only trusted directly under a heading. */
const DAMAGED_NOTE = /^\s*[?+>└\uFFFD]{1,3}\s/;
/** winPEAS colours lines throughout; a stray code printed from some file doesn't count. */
const MIN_COLORED_SHARE = 0.02;
const BANNER = /WinPEAS-ng|PEASS-ng|ADVISORY:|Do you like PEASS|Legend:/i;
const MITRE_IDS = String.raw`\((T\d{4}(?:\.\d{3})?(?:\s*,\s*T\d{4}(?:\.\d{3})?)*)\)`;
const TITLE_MITRE = new RegExp(String.raw`${MITRE_IDS}\s*$`);
/** Titles that end in a newline push their technique ids to the next line. */
const LONE_MITRE = new RegExp(String.raw`^\s*${MITRE_IDS}\s*$`);

interface Draft {
  readonly id: string;
  title: string;
  mitre: string[];
  notes: Line[];
  lines: Line[];
  children: Draft[];
  partial: boolean;
  layout: Layout;
}

const splitIds = (ids: string | undefined): string[] => (ids ? ids.split(/\s*,\s*/) : []);

function createDraft(heading: string, lineNumber: number, layout: Layout, partial = false): Draft {
  return {
    id: `s${lineNumber}`,
    title: heading.replace(TITLE_MITRE, '').trim(),
    mitre: splitIds(TITLE_MITRE.exec(heading)?.[1]),
    notes: [],
    lines: [],
    children: [],
    partial,
    layout,
  };
}

const isHeading = (text: string): boolean => MAIN_HEADING.test(text) || HEADING.test(text) || LINUX_SUB_HEADING.test(text) || ps1Heading(text) !== null;

function toLines(source: readonly RepairedLine[]): Line[] {
  let color: Color | null = null;
  return source.map(({ number, text, startsPart }) => {
    const { segments, endColor } = parseAnsiLine(text, startsPart || isHeading(text) ? null : color);
    color = endColor;
    return { number, text: segments.map((s) => s.text).join(''), segments };
  });
}

/** Collects results that appear before any heading, as when a terminal dropped the start. */
function readCutOffStart(lines: readonly Line[], layout: Layout): Draft | null {
  const end = lines.findIndex((line) => isHeading(line.text));
  const before = lines.slice(0, end === -1 ? lines.length : end);
  if (before.some((line) => BANNER.test(line.text))) return null;
  const results = before.slice(before.findLastIndex((line) => isShellPrompt(line.text)) + 1);
  const first = results.find((line) => line.text.trim());
  return first ? { ...createDraft('Start of the scan (heading missing)', first.number, layout, true), lines: results } : null;
}

const isEmpty = (section: Draft): boolean => !section.lines.some((line) => line.text.trim());

/** winPEAS.ps1 has one level of headings, collected here into named groups. */
function buildPs1Sections(lines: readonly Line[]): Draft[] {
  const groups: Draft[] = [];
  let group: Draft | null = null;
  let current: Draft | null = null;
  for (const line of lines) {
    const title = ps1Heading(line.text);
    if (title && (!current || endsSection(current.title, title))) {
      const groupTitle = ps1Group(title);
      if (!group || (groupTitle && group.title !== groupTitle)) {
        group = { ...createDraft(groupTitle ?? 'Other checks', line.number, 'ps1'), id: `g${line.number}` };
        groups.push(group);
      }
      current = createDraft(title, line.number, 'ps1');
      group.children.push(current);
    } else if (current && isShellPrompt(line.text) && !printsOtherText(current.title)) {
      current = null;
    } else {
      current?.lines.push(line);
    }
  }
  return groups;
}

function buildExeSections(lines: readonly Line[]): Draft[] {
  const sections: Draft[] = [];
  let main: Draft | null = null;
  let current: Draft | null = null;

  for (const line of lines) {
    const mainTitle = MAIN_HEADING.exec(line.text)?.[1]?.trim();
    const title = HEADING.exec(line.text)?.[1]?.trim();
    if (mainTitle) {
      main = createDraft(mainTitle, line.number, 'exe');
      sections.push(main);
      current = main;
    } else if (title) {
      current = createDraft(title, line.number, 'exe');
      // Sections are kept in order, so repeated titles never overwrite each other.
      (main?.children ?? sections).push(current);
    } else if (isShellPrompt(line.text) && !printsOtherText(current?.title ?? '')) {
      current = null; // what follows is another command, not winPEAS
    } else if (!current) {
      continue; // banner, legend and shell output
    } else if (NOTE.test(line.text) || (DAMAGED_NOTE.test(line.text) && isEmpty(current))) {
      current.notes.push(line);
    } else if (LONE_MITRE.test(line.text) && !current.mitre.length && isEmpty(current)) {
      current.mitre = splitIds(LONE_MITRE.exec(line.text)?.[1]);
    } else {
      current.lines.push(line);
    }
  }
  return sections;
}

const SECTION_BUILDERS: Readonly<Record<Layout, (lines: readonly Line[]) => Section[]>> = {
  exe: buildExeSections, ps1: buildPs1Sections, linpeas: buildLinuxSections,
};

function buildSections(lines: readonly Line[], source: readonly RepairedLine[]): Section[] {
  const starts = source.flatMap(({ layout, startsPart }, index) =>
    (startsPart || source[index - 1]?.layout !== layout ? [index] : []));
  return starts.flatMap((start, i) => {
    const stretch = lines.slice(start, starts[i + 1] ?? lines.length);
    const layout = source[start]?.layout ?? 'exe';
    const cutOffStart = source[start]?.startsPart ? readCutOffStart(stretch, layout) : null;
    const sections = SECTION_BUILDERS[layout](stretch);
    return cutOffStart ? [cutOffStart, ...sections] : sections;
  });
}

/** PowerShell wraps long variables onto indented lines, which carry no name of their own. */
function markWrappedSecrets(lines: readonly Line[], source: readonly RepairedLine[]): Line[] {
  let inVariables = false;
  let isSecret = false;
  return lines.map((line, index) => {
    const title = ps1Heading(line.text);
    if (source[index]?.startsPart) inVariables = false;
    if (title) inVariables = /^ENVIRONMENT VARIABLES/i.test(title);
    if (!inVariables) return line;
    if (/^\s*\S/.test(line.text) && !line.text.startsWith(' ')) isSecret = SECRET_VARIABLE.test(line.text);
    return isSecret && line.text.startsWith(' ') ? { ...line, continuesSecret: true as const } : line;
  });
}

export const allSections = (sections: readonly Section[]): Section[] =>
  sections.flatMap((section) => [section, ...allSections(section.children)]);

function readHost(sections: readonly Section[]): Host {
  const find = (section: RegExp, label: RegExp): string | null => {
    const lines = allSections(sections).filter((s) => section.test(s.title)).flatMap((s) => s.lines);
    for (const line of lines) {
      const value = label.exec(line.text)?.[1]?.trim();
      if (value) return value;
    }
    return null;
  };
  return {
    name: find(/^(Basic )?System Information/i, /^\s*Host ?name:\s*(.+)$/i),
    os: find(/^(Basic )?System Information/i, /^\s*(?:OS Name|ProductName):\s*(.+)$/i),
    user: find(/^Users$/i, /^\s*Current user:\s*(.+)$/i)
      ?? find(/^Check (Token access|if you are inside)/i, /^(\S+\\.{1,64}?)\s+S-1-5-21-[\d-]+$/),
  };
}

/** Repairs winPEAS output and splits it into ordered sections. Never throws on odd input. */
export function parseScan(text: string, tool: Tool = 'winpeas'): Scan {
  const { lines: source, ...repairs } = repairText(text, tool);
  const lines = markPrivateKeys(markWrappedSecrets(toLines(source), source)).map((line) => ({ ...line, tool }));
  const sections = buildSections(lines, source);
  const nonBlank = lines.filter((line) => line.text.trim()).length;
  const colored = lines.filter((line) => line.segments.some((segment) => segment.color !== null)).length;
  return {
    lines,
    sections,
    hasColor: colored > nonBlank * MIN_COLORED_SHARE,
    host: tool === 'linpeas' ? readLinuxHost(sections) : readHost(sections),
    repairs,
    tool,
  };
}
