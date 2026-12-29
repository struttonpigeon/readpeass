import { useState } from 'react';
import type { DragEvent } from 'react';
import { SAMPLE_SCAN } from '../sample/sample';
import type { LoadedReport } from './loadReport';
import { LoadError, loadFile, loadText } from './loadReport';

interface Props {
  readonly initialText: string;
  readonly onLoad: (loaded: LoadedReport) => void;
}

export function OpenScreen({ initialText, onLoad }: Props) {
  const [text, setText] = useState(initialText);
  const [error, setError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);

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
    if (file) void open(() => loadFile(file));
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
      <h1>See what matters in a winPEAS scan</h1>
      <p className="lead">Paste the output to get a short, ranked list with plain explanations. Messy terminal text is fine.</p>
      <textarea autoFocus aria-label="winPEAS output" className={dragging ? 'dragging' : undefined} rows={12}
        spellCheck={false} placeholder="Paste winPEAS output here, or drop a file" value={text}
        onChange={(event) => { setText(event.target.value); setError(null); }} />
      {error && <p className="error" role="alert">{error}</p>}
      <div className="open-actions">
        <button type="button" className="primary" disabled={!text.trim()} onClick={() => void open(() => loadText(text, 'Pasted scan'))}>
          Show results
        </button>
        <label className="file-button">
          <input type="file" aria-label="Choose a scan file" onChange={(event) => {
            openFile(event.target.files?.[0]);
            event.target.value = ''; // lets the same file be chosen again
          }} />
          Choose a file
        </label>
        <button type="button" className="link" onClick={() => void open(() => loadText(SAMPLE_SCAN, 'Example scan'))}>Try an example</button>
      </div>
      <details>
        <summary>Tips for copying from a terminal</summary>
        <ul>
          <li>Copy as much as you can, including the headings. Several copies can go in the box one after another.</li>
          <li>If the start scrolls away, run one part at a time: <code>.\winPEASany.exe quiet servicesinfo</code></li>
          <li>Or save it all to <code>out.txt</code> and transfer the file: <code>.\winPEASany.exe log</code></li>
        </ul>
      </details>
      <p className="privacy">Your scan stays in this page. Nothing is uploaded or saved.</p>
    </main>
  );
}
