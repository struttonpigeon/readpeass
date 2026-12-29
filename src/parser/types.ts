import type { Layout, Repairs } from './repair';

/** Which program wrote the output. */
export type Tool = 'winpeas' | 'linpeas';

/** "alert" is linPEAS's red on yellow, for what it rates most likely to matter. */
export type Color = 'alert' | 'red' | 'green' | 'yellow' | 'blue' | 'magenta' | 'cyan' | 'gray';

export interface Segment {
  readonly text: string;
  readonly color: Color | null;
}

export interface Line {
  /** 1-based position in the original file. */
  readonly number: number;
  /** Line text without colour codes. */
  readonly text: string;
  readonly segments: readonly Segment[];
  /** True when this is the wrapped remainder of a secret on an earlier line. */
  readonly continuesSecret?: true;
  readonly tool?: Tool;
}

export interface Section {
  readonly id: string;
  readonly title: string;
  readonly mitre: readonly string[];
  /** winPEAS notes and links, printed with a leading "╚". */
  readonly notes: readonly Line[];
  readonly lines: readonly Line[];
  readonly children: readonly Section[];
  /** True for results whose heading is missing because the start was cut off. */
  readonly partial: boolean;
  /** Which version of winPEAS printed it; one paste can hold both. */
  readonly layout: Layout;
}

export interface Host {
  readonly name: string | null;
  readonly os: string | null;
  readonly user: string | null;
}

export interface Scan {
  readonly lines: readonly Line[];
  readonly sections: readonly Section[];
  readonly hasColor: boolean;
  readonly host: Host;
  readonly repairs: Repairs;
  readonly tool: Tool;
}

const hasColor = (line: Line, colors: readonly Color[]): boolean =>
  line.segments.some(({ color, text }) => color !== null && colors.includes(color) && text.trim() !== '');

export const isAlert = (line: Line): boolean => hasColor(line, ['alert']);
export const isRed = (line: Line): boolean => hasColor(line, ['alert', 'red']);
