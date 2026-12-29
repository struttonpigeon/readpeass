import type { Line } from './types';

/** Ends the line, so that code which only mentions the words doesn't count. */
const BEGIN = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----\s*$/;
const END = /^\s*-----END [A-Z0-9 ]{0,40}PRIVATE KEY/;
/** PuTTY keys say how many lines follow. */
const PUTTY = /^Private-Lines:\s*(\d{1,3})\s*$/;
const KEY_TEXT = /^\s*[A-Za-z0-9+/=]{1,200}\s*$/;
const KEY_HEADER = /^(?:Proc-Type|DEK-Info|Version|Comment|Hash):/;

/** Finds the lines of printed private keys. None of them look secret alone. */
export function markPrivateKeys(lines: readonly Line[]): Line[] {
  const hidden = new Set<number>();
  let inKey = false;
  let puttyLines = 0;
  lines.forEach(({ text }, index) => {
    if (BEGIN.test(text)) {
      inKey = true;
    } else if (END.test(text)) {
      // With the start cut off, everything above that looks like key text belongs to it.
      for (let i = index - 1; !inKey && i >= 0 && KEY_TEXT.test(lines[i]?.text ?? ''); i -= 1) hidden.add(i);
      inKey = false;
    } else if (inKey && (KEY_TEXT.test(text) || KEY_HEADER.test(text) || text.trim() === '')) {
      hidden.add(index);
    } else {
      inKey = false;
      if (puttyLines > 0) hidden.add(index);
      puttyLines = Math.max(0, puttyLines - 1);
      puttyLines = Number(PUTTY.exec(text)?.[1] ?? puttyLines);
    }
  });
  return lines.map((line, index) => (hidden.has(index) ? { ...line, continuesSecret: true as const } : line));
}
