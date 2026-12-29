import { allSections } from '../parser/parse';
import type { Line, Scan, Section } from '../parser/types';
import type { Evidence } from './types';

/** Finds sections by title. A section that lost its heading could be any of them. */
export const sectionsNamed = (scan: Scan, title: RegExp): Section[] =>
  allSections(scan.sections).filter((section) => section.partial || title.test(section.title));

export const withoutPartial = (scan: Scan): Scan =>
  ({ ...scan, sections: scan.sections.filter((section) => !section.partial) });

const isBoundary = (line: Line): boolean => /^\s*(={5,}\s*)?$/.test(line.text);

/** Splits section lines into the entries winPEAS separates with blanks or "=====". */
export function toBlocks(lines: readonly Line[]): Line[][] {
  const blocks: Line[][] = [];
  let block: Line[] = [];
  for (const line of lines) {
    if (!isBoundary(line)) {
      block.push(line);
    } else if (block.length > 0) {
      blocks.push(block);
      block = [];
    }
  }
  return block.length > 0 ? [...blocks, block] : blocks;
}

/** Every matching line is its own occurrence. */
export const linesIn =
  (title: RegExp, pattern: RegExp, accept: (line: Line, scan: Scan) => boolean = () => true) =>
  (scan: Scan): Evidence[] =>
    sectionsNamed(scan, title).flatMap((section) =>
      section.lines
        .filter((line) => pattern.test(line.text) && accept(line, scan))
        .map((line) => ({ sectionTitle: section.title, lines: [line] })),
    );

/** Every entry holding a match is one occurrence, shown with its first line for context. */
export const entriesIn =
  (title: RegExp, pattern: RegExp, accept: (block: readonly Line[]) => boolean = () => true) =>
  (scan: Scan): Evidence[] =>
    sectionsNamed(scan, title).flatMap((section) =>
      toBlocks(section.lines)
        .filter((block) => block.some((line) => pattern.test(line.text)) && accept(block))
        .map((block) => ({
          sectionTitle: section.title,
          lines: block.filter((line, index) => index === 0 || pattern.test(line.text)),
        })),
    );

/** Like linesIn, for results winPEAS prints as "╚" notes, which may have lost that symbol. */
export const notesIn =
  (title: RegExp, pattern: RegExp) =>
  (scan: Scan): Evidence[] =>
    sectionsNamed(scan, title).flatMap((section) =>
      [...section.notes, ...section.lines]
        .filter((line) => pattern.test(line.text))
        .map((line) => ({ sectionTitle: section.title, lines: [line] })),
    );
