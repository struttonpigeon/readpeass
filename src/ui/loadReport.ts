import { decodeScan } from '../parser/decode';
import { detectTool, detectTools } from '../parser/detect';
import { parseScan } from '../parser/parse';
import type { Tool } from '../parser/types';
import { analyze } from '../rules/analyze';
import type { Report } from '../rules/types';

const MAX_FILE_MB = 300;

/** An error whose message is written for the person using the page. */
export class LoadError extends Error {}

export interface LoadedReport {
  readonly report: Report;
  readonly fileName: string;
  readonly text: string;
  /** True when the text encoding had to be guessed. */
  readonly guessedEncoding: boolean;
  /** The tool that was selected, when the text turned out to be from the other one. */
  readonly correctedFrom: Tool | null;
}

export const TOOL_NAMES: Readonly<Record<Tool, string>> = { winpeas: 'winPEAS', linpeas: 'linPEAS' };

export function loadText(text: string, fileName: string, selected: Tool, guessedEncoding = false): LoadedReport {
  if (!text.trim()) throw new LoadError('That scan is empty. Check that it finished and saved its output.');
  if (detectTools(text).size > 1) {
    throw new LoadError('This has output from both winPEAS and linPEAS. Open each scan separately.');
  }
  const tool = detectTool(text) ?? selected;
  const scan = parseScan(text, tool);
  const report = analyze(scan);
  // Text with no headings is still useful when it holds results a rule recognizes.
  if (report.findings.length === 0 && scan.sections.every((section) => section.partial)) {
    throw new LoadError(`No ${TOOL_NAMES[tool]} results were recognized. Copy more of the output, including a heading such as “Users Information”.`);
  }
  return { report, fileName, text, guessedEncoding, correctedFrom: tool === selected ? null : selected };
}

export async function loadFile(file: File, selected: Tool): Promise<LoadedReport> {
  if (file.size > MAX_FILE_MB * 1024 * 1024) {
    throw new LoadError(`That file is larger than ${MAX_FILE_MB} MB. Run the scan again without its file search, or open part of the file.`);
  }
  const { text, encoding } = decodeScan(await file.arrayBuffer());
  return loadText(text, file.name, selected, encoding === 'ibm866');
}
