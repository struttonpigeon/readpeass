import { LINUX_CHECK_TITLES } from '../linux/titles';
import { MORE_OUTPUT_MARKER } from './repair';
import { CHECK_TITLES, PS1_TITLES } from './titles';
import type { Tool } from './types';

const SAMPLE_LENGTH = 1_000_000;
const SIGNS: Readonly<Record<Tool, RegExp>> = {
  winpeas: /winpeas|windows-hardening\/|\bHKLM\b|C:\\Windows\\|^={9}\|\|/gim,
  linpeas: /linpeas|linux-hardening\/|\buid=\d+\(|^[-d][rwxsStT-]{9} |\/etc\/|\/usr\/bin\/|\.(?:bash|zsh)_history/gim,
};
/** Headings are the surest sign. Short ones, such as "PATH", are too common to count. */
const HEADING_WEIGHT = 3;
const MIN_TITLE_LENGTH = 10;
const longTitles = (titles: readonly string[]) => titles.filter((title) => title.length >= MIN_TITLE_LENGTH);
const TITLES: Readonly<Record<Tool, readonly string[]>> = {
  winpeas: longTitles([...CHECK_TITLES, ...PS1_TITLES]),
  linpeas: longTitles(LINUX_CHECK_TITLES),
};
/** One tool's signs must clearly outnumber the other's; people also scan folders that mention both. */
const CLEAR_LEAD = 2;

/** Works out which tool wrote some output, or returns null when it could be either. */
export function detectTool(text: string): Tool | null {
  const sample = text.slice(0, SAMPLE_LENGTH);
  const score = (tool: Tool): number => (sample.match(SIGNS[tool])?.length ?? 0)
    + TITLES[tool].filter((title) => sample.includes(title)).length * HEADING_WEIGHT;
  const windows = score('winpeas');
  const linux = score('linpeas');
  if (windows > linux * CLEAR_LEAD) return 'winpeas';
  if (linux > windows * CLEAR_LEAD) return 'linpeas';
  return null;
}

/** The tools found across scans that were added one after another. */
export const detectTools = (text: string): ReadonlySet<Tool> =>
  new Set(text.split(MORE_OUTPUT_MARKER).map(detectTool).filter((tool) => tool !== null));
