import { useMemo, useState } from 'react';
import type { Line } from '../parser/types';
import { isRed } from '../parser/types';
import { displayText } from '../rules/mask';

const ROW_HEIGHT = 22;
const MAX_VISIBLE_ROWS = 28;
const OVERSCAN = 10;

export interface ListedLine {
  readonly line: Line;
  readonly sectionTitle: string;
}

interface Props {
  readonly items: readonly ListedLine[];
  readonly label: string;
}

/** Shows scan lines with secrets hidden. Only rows in view are drawn, so big scans stay fast. */
export function LineList({ items, label }: Props) {
  const [revealed, setRevealed] = useState(false);
  const [copyStatus, setCopyStatus] = useState('Copy');
  const [scrollTop, setScrollTop] = useState(0);

  const texts = useMemo(
    () => items.map(({ line, sectionTitle }) => displayText(line, sectionTitle)),
    [items],
  );
  const hasSecrets = texts.some((t) => t.original !== t.masked);
  const height = Math.min(items.length, MAX_VISIBLE_ROWS) * ROW_HEIGHT;
  const maxScroll = Math.max(0, items.length * ROW_HEIGHT - height);
  const start = Math.max(0, Math.floor(Math.min(scrollTop, maxScroll) / ROW_HEIGHT) - OVERSCAN);
  const rows = items.slice(start, start + MAX_VISIBLE_ROWS + OVERSCAN * 2);
  const shown = (index: number) => (revealed ? texts[index]?.original : texts[index]?.masked) ?? '';

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(items.map((_, index) => shown(index)).join('\n'));
      setCopyStatus('Copied');
    } catch (cause) {
      console.error('Clipboard write failed', cause);
      setCopyStatus('Copy failed');
    }
  };

  return (
    <div className="lines">
      <div className="lines-bar">
        <span>{items.length === 1 ? '1 line' : `${items.length.toLocaleString()} lines`}</span>
        {hasSecrets && (
          <button type="button" aria-pressed={revealed} onClick={() => { setRevealed(!revealed); setCopyStatus('Copy'); }}>
            {revealed ? 'Hide secrets' : 'Show secrets'}
          </button>
        )}
        <button type="button" onClick={() => void copy()}><span aria-live="polite">{copyStatus}</span></button>
      </div>
      <div className="lines-scroll" role="region" aria-label={label} tabIndex={0}
        style={{ maxHeight: height + 18 }} onScroll={(event) => setScrollTop(event.currentTarget.scrollTop)}>
        <div style={{ paddingTop: start * ROW_HEIGHT, paddingBottom: Math.max(0, items.length - start - rows.length) * ROW_HEIGHT }}>
          {rows.map(({ line }, offset) => {
            const text = shown(start + offset);
            return (
              <div className={isRed(line) ? 'line red' : 'line'} key={line.number}>
                <span className="line-number">{line.number}</span>
                <span>
                  {text === line.text
                    ? line.segments.map((s, i) => <span className={s.color ? `c-${s.color}` : undefined} key={i}>{s.text}</span>)
                    : text}
                </span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
