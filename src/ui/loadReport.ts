import { decodeScan } from '../parser/decode';
import { parseScan } from '../parser/parse';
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
}

export function loadText(text: string, fileName: string, guessedEncoding = false): LoadedReport {
  if (!text.trim()) throw new LoadError('That scan is empty. Check that winPEAS finished and saved its output.');
  const scan = parseScan(text);
  const report = analyze(scan);
  // Text with no headings is still useful when it holds results a rule recognizes.
  if (report.findings.length === 0 && scan.sections.every((section) => section.partial)) {
    throw new LoadError('No winPEAS results were recognized. Copy more of the output, including a heading such as “Users Information”.');
  }
  return { report, fileName, text, guessedEncoding };
}

export async function loadFile(file: File): Promise<LoadedReport> {
  if (file.size > MAX_FILE_MB * 1024 * 1024) {
    throw new LoadError(`That file is larger than ${MAX_FILE_MB} MB. Run winPEAS again without its file search, or open part of the file.`);
  }
  const { text, encoding } = decodeScan(await file.arrayBuffer());
  return loadText(text, file.name, encoding === 'ibm866');
}
