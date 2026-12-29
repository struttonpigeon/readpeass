export interface DecodedText {
  readonly text: string;
  readonly encoding: 'utf-8' | 'utf-16le' | 'utf-16be' | 'ibm866';
}

const SNIFF_BYTES = 2000;
const NULL_BYTE_RATIO = 0.2;
const HEADING_CHARACTER = '═';

/** Share of zero bytes at even or odd offsets; ASCII text in UTF-16 has many on one side. */
function nullRatio(bytes: Uint8Array, offset: 0 | 1): number {
  const sample = bytes.subarray(0, SNIFF_BYTES);
  const positions = Math.floor(sample.length / 2);
  if (positions === 0) return 0;
  const nulls = sample.reduce((n, b, i) => (i % 2 === offset && b === 0 ? n + 1 : n), 0);
  return nulls / positions;
}

function detectUtf16(bytes: Uint8Array): 'utf-16le' | 'utf-16be' | null {
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return 'utf-16le';
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return 'utf-16be';
  if (nullRatio(bytes, 1) > NULL_BYTE_RATIO) return 'utf-16le';
  if (nullRatio(bytes, 0) > NULL_BYTE_RATIO) return 'utf-16be';
  return null;
}

/**
 * Decodes a saved scan. PowerShell's ">" writes UTF-16, and cmd.exe can write the
 * console code page. IBM866 stands in for that last case: it places the box-drawing
 * characters used in headings where CP437 and CP850 do. Accented letters may be wrong.
 * A few damaged bytes, as in a scan that was cut off, don't rule out UTF-8.
 */
export function decodeScan(buffer: ArrayBuffer): DecodedText {
  const bytes = new Uint8Array(buffer);
  const utf16 = detectUtf16(bytes);
  if (utf16) return { text: new TextDecoder(utf16).decode(bytes), encoding: utf16 };
  const text = new TextDecoder('utf-8').decode(bytes);
  if (!text.includes('\uFFFD') || text.includes(HEADING_CHARACTER)) return { text, encoding: 'utf-8' };
  const dosText = new TextDecoder('ibm866').decode(bytes);
  return dosText.includes(HEADING_CHARACTER) ? { text: dosText, encoding: 'ibm866' } : { text, encoding: 'utf-8' };
}
