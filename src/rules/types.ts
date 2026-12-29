import type { Line, Scan } from '../parser/types';

export const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const CATEGORIES = ['Passwords', 'Services', 'Users', 'Programs', 'Files', 'System'] as const;
export type Category = (typeof CATEGORIES)[number];

/** One occurrence, such as one service, with the lines that show it. */
export interface Evidence {
  readonly sectionTitle: string;
  readonly lines: readonly Line[];
}

export interface Rule {
  readonly id: string;
  readonly title: string;
  readonly severity: Severity;
  readonly category: Category;
  readonly meaning: string;
  readonly impact: string;
  readonly verify: string;
  readonly fix: string;
  /** Set when the wording is too general to trust without its section heading. */
  readonly needsHeading?: true;
  readonly find: (scan: Scan) => readonly Evidence[];
}

export interface Finding extends Omit<Rule, 'find'> {
  readonly evidence: readonly Evidence[];
  readonly links: readonly string[];
  readonly mitre: readonly string[];
}

export interface ReviewGroup {
  readonly sectionTitle: string;
  readonly lines: readonly Line[];
}

export interface Report {
  readonly scan: Scan;
  readonly findings: readonly Finding[];
  /** Lines that look important but that no rule explains. */
  readonly review: readonly ReviewGroup[];
  /** Results left out on purpose, by count. */
  readonly omitted: { readonly administratorAccess: number; readonly ownFiles: number; readonly unlikelyFiles: number; readonly otherNames: number; readonly redLines: number; readonly alertLines: number; readonly passwordLines: number };
}
