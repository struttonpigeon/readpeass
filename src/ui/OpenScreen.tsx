import { useState } from 'react';
import type { DragEvent, ReactNode } from 'react';
import type { Tool } from '../parser/types';
import { LINUX_SAMPLE_SCAN } from '../sample/linuxSample';
import { SAMPLE_SCAN } from '../sample/sample';
import type { LoadedReport } from './loadReport';
import { LoadError, loadFile, loadText, TOOL_NAMES } from './loadReport';

interface Props {
  readonly initialText: string;
  readonly tool: Tool;
  readonly onTool: (tool: Tool) => void;
  readonly onLoad: (loaded: LoadedReport) => void;
}

const TOOLS: readonly Tool[] = ['winpeas', 'linpeas'];
const SYSTEMS: Readonly<Record<Tool, string>> = { winpeas: 'Windows', linpeas: 'Linux' };
const SAMPLES: Readonly<Record<Tool, string>> = { winpeas: SAMPLE_SCAN, linpeas: LINUX_SAMPLE_SCAN };

const TIPS: Readonly<Record<Tool, ReactNode>> = {
  winpeas: (
    <>
      <li>If the start scrolls away, run one part at a time: <code>.\winPEASany.exe quiet servicesinfo</code></li>
      <li>Or save it all to <code>out.txt</code> and transfer the file: <code>.\winPEASany.exe log</code></li>
    </>
  ),
  linpeas: (
    <>
      <li>If the start scrolls away, save a copy while it runs: <code>./linpeas.sh | tee /tmp/scan.out</code></li>
      <li>Keep the colors if you can, because they help with ranking. Saving with <code>tee</code> does.</li>
    </>
  ),
};

function ToolSwitch({ tool, onTool }: Pick<Props, 'tool' | 'onTool'>) {
  return (
    <div className="tool-switch" role="radiogroup" aria-label="Which tool made the output?">
      {TOOLS.map((option) => (
        <label key={option}>
          <input type="radio" name="tool" value={option} checked={tool === option} onChange={() => onTool(option)} />
          {TOOL_NAMES[option]} <small>{SYSTEMS[option]}</small>
        </label>
      ))}
    </div>
  );
}

export function OpenScreen({ initialText, tool, onTool, onLoad }: Props) {
  const [text, setText] = useState(initialText);
  const [error, setError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const toolName = TOOL_NAMES[tool];

  const open = async (load: () => LoadedReport | Promise<LoadedReport>) => {
    setError(null);
    try {
      onLoad(await load());
    } catch (cause) {
      if (!(cause instanceof LoadError)) console.error('Could not open the scan', cause);
      setError(cause instanceof LoadError ? cause.message : 'The scan couldn’t be read. Try copying or saving it again.');
    }
  };
  const openFile = (file: File | undefined) => {
    if (file) void open(() => loadFile(file, tool));
  };
  const drop = (event: DragEvent) => {
    setDragging(false);
    if (event.dataTransfer.files.length === 0) return; // dragged text goes into the box as usual
    event.preventDefault();
    openFile(event.dataTransfer.files[0]);
  };

  return (
    <main className="open" onDrop={drop} onDragLeave={() => setDragging(false)}
      onDragOver={(event) => {
        if (!event.dataTransfer.types.includes('Files')) return;
        event.preventDefault();
        setDragging(true);
      }}>
      <ToolSwitch tool={tool} onTool={(next) => { onTool(next); setError(null); }} />
      <h1>See what matters in a {toolName} scan</h1>
      <p className="lead">Paste the output to get a short, ranked list with plain explanations. Messy terminal text is fine.</p>
      <textarea autoFocus aria-label="Scan output" className={dragging ? 'dragging' : undefined} rows={12}
        spellCheck={false} placeholder={`Paste ${toolName} output here, or drop a file`} value={text}
        onChange={(event) => { setText(event.target.value); setError(null); }} />
      {error && <p className="error" role="alert">{error}</p>}
      <div className="open-actions">
        <button type="button" className="primary" disabled={!text.trim()} onClick={() => void open(() => loadText(text, 'Pasted scan', tool))}>
          Show results
        </button>
        <label className="file-button">
          <input type="file" aria-label="Choose a scan file" onChange={(event) => {
            openFile(event.target.files?.[0]);
            event.target.value = ''; // lets the same file be chosen again
          }} />
          Choose a file
        </label>
        <button type="button" className="link" onClick={() => void open(() => loadText(SAMPLES[tool], 'Example scan', tool))}>Try an example</button>
      </div>
      <details>
        <summary>Tips for copying from a terminal</summary>
        <ul>
          <li>Copy as much as you can, including the headings. Several copies can go in the box one after another.</li>
          {TIPS[tool]}
        </ul>
      </details>
      <p className="privacy">Your scan stays in this page. Nothing is uploaded or saved.</p>
    </main>
  );
}
