import { useDeferredValue, useEffect, useRef, useState } from 'react';
import { MORE_OUTPUT_MARKER } from '../parser/repair';
import type { Report } from '../rules/types';
import { CATEGORIES } from '../rules/types';
import { FindingDetail } from './FindingViews';
import type { Tool } from '../parser/types';
import type { LoadedReport } from './loadReport';
import { TOOL_NAMES } from './loadReport';
import { OpenScreen } from './OpenScreen';
import { FindingsPage, RawPage, ReviewPage, SearchPage, SectionsPage, StartPage } from './pages';

/** Text boxes become unusable with more than this. */
const MAX_EDITABLE_LENGTH = 5_000_000;

type Page = 'start' | 'review' | 'sections' | 'raw' | (typeof CATEGORIES)[number];

interface NavItem {
  readonly page: Page;
  readonly label: string;
  readonly count?: number;
}

function navItems({ findings, review }: Report): NavItem[] {
  const categories = CATEGORIES.map((category) => ({
    page: category, label: category, count: findings.filter((f) => f.category === category).length,
  })).filter((item) => item.count > 0);
  const reviewCount = review.reduce((total, group) => total + group.lines.length, 0);
  return [
    { page: 'start', label: 'Start here' },
    ...categories,
    ...(reviewCount > 0 ? [{ page: 'review' as const, label: 'Needs review', count: reviewCount }] : []),
    { page: 'sections', label: 'All sections' },
    { page: 'raw', label: 'Raw output' },
  ];
}

function PageContent({ report, page, onSelect, onPage }: {
  readonly report: Report;
  readonly page: Page;
  readonly onSelect: (id: string) => void;
  readonly onPage: (page: Page) => void;
}) {
  switch (page) {
    case 'start': return <StartPage report={report} onSelect={onSelect} onReview={() => onPage('review')} />;
    case 'review': return <ReviewPage report={report} />;
    case 'sections': return <SectionsPage report={report} />;
    case 'raw': return <RawPage report={report} />;
    default: return <FindingsPage title={page} findings={report.findings.filter((f) => f.category === page)} onSelect={onSelect} />;
  }
}

interface ViewerProps {
  readonly loaded: LoadedReport;
  readonly onAddMore: () => void;
  readonly onClose: () => void;
}

function Viewer({ loaded, onAddMore, onClose }: ViewerProps) {
  const { report, fileName, guessedEncoding, correctedFrom } = loaded;
  const toolName = TOOL_NAMES[report.scan.tool];
  const { host } = report.scan;
  const [page, setPage] = useState<Page>('start');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [visit, setVisit] = useState(0);
  const deferredQuery = useDeferredValue(query);
  const content = useRef<HTMLElement>(null);
  const selected = report.findings.find((f) => f.id === selectedId);

  // A new view starts at the top, and keyboard focus moves with it. Typing a search
  // also changes the view, but must keep focus in the search box.
  useEffect(() => {
    content.current?.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }, [visit]);

  const goTo = (next: Page) => { setPage(next); setSelectedId(null); setQuery(''); setVisit((n) => n + 1); };
  const select = (id: string | null) => { setSelectedId(id); setVisit((n) => n + 1); };

  return (
    <div className="viewer">
      <header>
        <div className="host">
          <strong>{host.name ?? fileName} <span className="tool-tag">{toolName}</span></strong>
          <span>{[host.os, host.user && `scanned as ${host.user}`].filter(Boolean).join(' · ')}</span>
        </div>
        <input type="search" aria-label="Search the scan" placeholder="Search the scan" value={query}
          onChange={(event) => { setQuery(event.target.value); setSelectedId(null); }} />
        {loaded.text.length <= MAX_EDITABLE_LENGTH && <button type="button" onClick={onAddMore}>Add more output</button>}
        <button type="button" onClick={onClose}>New scan</button>
      </header>
      <nav aria-label="Report">
        {navItems(report).map((item) => (
          <button type="button" key={item.page} aria-current={!query && page === item.page ? 'page' : undefined}
            onClick={() => goTo(item.page)}>
            {item.label}{item.count !== undefined && <span className="count">{item.count}</span>}
          </button>
        ))}
      </nav>
      <main ref={content} tabIndex={-1}>
        {correctedFrom && <p className="notice">This looks like {toolName} output, so it was read as {toolName} instead of {TOOL_NAMES[correctedFrom]}.</p>}
        {guessedEncoding && <p className="notice">This file uses an older text format, so accented letters may look wrong.</p>}
        {selected ? <FindingDetail key={selected.id} finding={selected} onBack={() => select(null)} />
          : deferredQuery.trim() ? <SearchPage report={report} query={deferredQuery} onSelect={select} />
            : <PageContent report={report} page={page} onSelect={select} onPage={goTo} />}
      </main>
    </div>
  );
}

export function App() {
  const [loaded, setLoaded] = useState<LoadedReport | null>(null);
  const [draft, setDraft] = useState('');
  const [tool, setTool] = useState<Tool>('winpeas');
  const load = (next: LoadedReport) => { setTool(next.report.scan.tool); setLoaded(next); };
  const reopenWith = (text: string) => { setDraft(text); setLoaded(null); };
  return loaded
    ? <Viewer loaded={loaded} onAddMore={() => reopenWith(`${loaded.text.trimEnd()}\n${MORE_OUTPUT_MARKER}\n`)} onClose={() => reopenWith('')} />
    : <OpenScreen initialText={draft} tool={tool} onTool={setTool} onLoad={load} />;
}
