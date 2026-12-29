import type { Color, Segment } from './types';

const ESCAPE_SEQUENCE = /\x1b\[([0-9;?]*)([A-Za-z])/g;

const COLOR_BY_CODE: Readonly<Record<number, Color>> = {
  30: 'gray', 31: 'red', 32: 'green', 33: 'yellow', 34: 'blue', 35: 'magenta', 36: 'cyan',
  90: 'gray', 91: 'red', 92: 'green', 93: 'yellow', 94: 'blue', 95: 'magenta', 96: 'cyan',
};

/** Extended colours carry extra numbers, such as "38;2;r;g;b", which are not codes themselves. */
const EXTENDED_COLOR = /(?:^|;)[34]8;(?:2;\d*;\d*;\d*|5;\d*)/g;
const YELLOW_BACKGROUND = 103;

function nextColor(params: string, current: Color | null): Color | null {
  const codes = params.replace(EXTENDED_COLOR, '');
  if (params !== '' && codes === '') return current;
  return codes.split(';').reduce<Color | null>((color, part) => {
    const code = Number(part || 0);
    if (code === YELLOW_BACKGROUND && color === 'red') return 'alert';
    // 0 resets; 37/39/97 are the terminal's ordinary text colours.
    if (code === 0 || code === 37 || code === 39 || code === 97) return null;
    return COLOR_BY_CODE[code] ?? color;
  }, current);
}

export interface ColoredLine {
  readonly segments: readonly Segment[];
  /** Colour still active at the end; winPEAS lets some messages span lines. */
  readonly endColor: Color | null;
}

export function parseAnsiLine(raw: string, startColor: Color | null): ColoredLine {
  const segments: Segment[] = [];
  let color = startColor;
  let position = 0;
  const push = (text: string) => {
    if (text) segments.push({ text, color });
  };
  for (const match of raw.matchAll(ESCAPE_SEQUENCE)) {
    push(raw.slice(position, match.index));
    if (match[2] === 'm') color = nextColor(match[1] ?? '', color);
    position = match.index + match[0].length;
  }
  push(raw.slice(position));
  return { segments, endColor: color };
}
