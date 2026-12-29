import { isUnixPrompt } from '../parser/repair';
import { LINUX_PRINTED_TEXT } from './titles';
import type { Host, Line, Section } from '../parser/types';

const MAIN = /^\s*═{5,}╣([^╠]*)╠═*\s*$/;
const CHECK = /^\s*╔═+╣(.*)$/;
const SUB = /^══╣(.*)$/;
const NOTE = /^\s*╚\s/;
/** A note whose "╚" became another symbol; only trusted directly under a heading. */
const DAMAGED_NOTE = /^\s*[?+>\uFFFD]{1,3}\s(?=https?:)/;
/** The top and bottom of the box around main headings. */
const BOX_EDGE = /^\s*(?:[╔╚]═+\S?|[?=+\uFFFD]{8,})\s*$/;
const MITRE = /\((T\d{4}(?:\.\d{3})?(?:,\s*T\d{4}(?:\.\d{3})?)*)\)\s*$/;

interface Draft extends Section {
  readonly notes: Line[];
  readonly lines: Line[];
  readonly children: Draft[];
}

function createDraft(heading: string, line: Line): Draft {
  const ids = MITRE.exec(heading)?.[1];
  return {
    id: `s${line.number}`, title: heading.replace(MITRE, '').trim(), mitre: ids ? ids.split(/,\s*/) : [],
    notes: [], lines: [], children: [], partial: false, layout: 'linpeas',
  };
}

/** Sorts linPEAS output into its three levels of headings. */
export function buildLinuxSections(lines: readonly Line[]): Section[] {
  const top: Draft[] = [];
  let main: Draft | null = null;
  let check: Draft | null = null;
  let current: Draft | null = null;
  const lastHeading = lines.findLastIndex(({ text }) => MAIN.test(text) || CHECK.test(text) || SUB.test(text));
  for (const [index, line] of lines.entries()) {
    const { text } = line;
    const mainTitle = MAIN.exec(text)?.[1]?.trim();
    const checkTitle = CHECK.exec(text)?.[1]?.trim();
    const subTitle = SUB.exec(text)?.[1]?.trim();
    if (mainTitle) {
      main = current = createDraft(mainTitle, line);
      check = null;
      top.push(main);
    } else if (checkTitle) {
      check = current = createDraft(checkTitle, line);
      (main?.children ?? top).push(check);
    } else if (subTitle) {
      current = createDraft(subTitle, line);
      (check?.children ?? main?.children ?? top).push(current);
    } else if (index > lastHeading && isUnixPrompt(text) && !LINUX_PRINTED_TEXT.test(current?.title ?? '')) {
      current = null; // what follows is another command, not linPEAS. Earlier ones are text it printed.
    } else if (!current || BOX_EDGE.test(text)) {
      continue; // banner, legend, shell output and heading boxes
    } else if (NOTE.test(text) || (DAMAGED_NOTE.test(text) && !current.lines.some((l) => l.text.trim()))) {
      current.notes.push(line);
    } else {
      current.lines.push(line);
    }
  }
  return top;
}

export function readLinuxHost(sections: readonly Section[]): Host {
  const lines = sections.flatMap((section) => [section, ...section.children]).flatMap((section) => section.lines);
  const find = (label: RegExp): string | null => {
    const line = lines.find(({ text }) => label.test(text));
    return (line && label.exec(line.text)?.[1]?.trim()) || null;
  };
  return {
    name: find(/^Hostname:\s*(\S+)/),
    os: find(/^Description:\s*(.+)$/) ?? find(/^OS:\s*(Linux version \S+)/),
    user: find(/^(?:User & Groups:\s*)?uid=\d+\(([^)]+)\)/),
  };
}
