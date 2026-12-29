import { useMemo } from 'react';
import { allSections } from '../parser/parse';
import type { Scan } from '../parser/types';
import type { Finding, Report, Severity } from '../rules/types';
import { SEVERITIES } from '../rules/types';
import { displayText } from '../rules/mask';
import { FindingList, SEVERITY_LABELS } from './FindingViews';
import { LineList } from './LineList';
import type { ListedLine } from './LineList';

const TOP_COUNT = 3;

const plural = (count: number, noun: string): string => `${count.toLocaleString()} ${noun}${count === 1 ? '' : 's'}`;

function RepairNotices({ scan }: { readonly scan: Scan }) {
  const { rejoinedLines, restoredHeadings, embeddedScan } = scan.repairs;
  const repairs = [
    rejoinedLines > 0 && `rejoined ${plural(rejoinedLines, 'broken line')}`,
    restoredHeadings > 0 && `repaired ${plural(restoredHeadings, 'heading')}`,
  ].filter(Boolean);
  return (
    <>
      {scan.sections.some((s) => s.partial) && (
        <p className="notice">The start of this scan is missing. Scroll up in your terminal, copy the earlier part, then choose “Add more output” and paste it at the top. If it’s gone, save the scan to a file instead.</p>
      )}
      {embeddedScan && (
        <p className="notice">Another scan appears inside this one and wasn’t read. If you pasted two scans together, open the first, then use “Add more output” for the second.</p>
      )}
      {repairs.length > 0 && <p className="notice">Cleaned up the text: {repairs.join(' and ')}.</p>}
    </>
  );
}

function OmittedNotice({ report }: { readonly report: Report }) {
  const { administratorAccess, ownFiles, unlikelyFiles, otherNames, redLines, alertLines, passwordLines } = report.omitted;
  if (Object.values(report.omitted).every((count) => count === 0)) return null;
  return (
    <div className="notice">
      <strong>Left out to cut noise</strong>
      <ul>
        {administratorAccess > 0 && <li>{plural(administratorAccess, 'permission')} held only by administrators, which is normal.</li>}
        {ownFiles > 0 && <li>{plural(ownFiles, 'permission')} this user has on their own files.</li>}
        {unlikelyFiles > 0 && <li>{plural(unlikelyFiles, 'file')} that matched a password pattern but didn’t seem to hold one. This is a guess, so check if you’re stuck.</li>}
        {alertLines > 0 && <li>{plural(alertLines, 'line')} marked red on yellow where that is usually normal, such as what root’s own programs can do and network settings.</li>}
        {redLines > 0 && <li>{plural(redLines, 'line')} that linPEAS colors plain red. It does that for many normal things.</li>}
        {passwordLines > 0 && <li>{plural(passwordLines, 'line')} from password searches that didn’t seem to hold one. This is a guess, so check if you’re stuck.</li>}
        {otherNames > 0 && <li>{plural(otherNames, 'file')} listed only for having “user” or “pass” in the name.</li>}
      </ul>
      They’re still under “All sections”.
    </div>
  );
}

interface FindingsProps {
  readonly report: Report;
  readonly onSelect: (id: string) => void;
}

export function StartPage({ report, onSelect, onReview }: FindingsProps & { readonly onReview: () => void }) {
  const { findings, review, scan } = report;
  const count = (severity: Severity) => findings.filter((f) => f.severity === severity).length;
  const reviewCount = review.reduce((total, group) => total + group.lines.length, 0);
  const rest = findings.length - TOP_COUNT;
  return (
    <>
      <h1>Start here</h1>
      <RepairNotices scan={scan} />
      <ul className="totals" aria-label="Findings by severity">
        {SEVERITIES.map((s) => <li className={s} key={s}><strong>{count(s)}</strong> {SEVERITY_LABELS[s]}</li>)}
      </ul>
      {findings.length > 0 ? (
        <>
          <h2>{findings.length > TOP_COUNT ? `Check these ${TOP_COUNT} first` : 'Check these first'}</h2>
          <FindingList findings={findings.slice(0, TOP_COUNT)} onSelect={onSelect} />
          {rest > 0 && <><h2>Then look at these</h2><FindingList findings={findings.slice(TOP_COUNT)} onSelect={onSelect} /></>}
        </>
      ) : (
        <p className="notice">No known issues were recognized. That doesn’t prove the computer is secure, so look through the sections too.</p>
      )}
      <OmittedNotice report={report} />
      {reviewCount > 0 && (
        <p className="notice">
          {reviewCount} more {reviewCount === 1 ? 'line looks' : 'lines look'} important, but this page can’t explain {reviewCount === 1 ? 'it' : 'them'}.{' '}
          <button type="button" className="link" onClick={onReview}>Review them</button>
        </p>
      )}
    </>
  );
}

export function FindingsPage({ title, findings, onSelect }: {
  readonly title: string;
  readonly findings: readonly Finding[];
  readonly onSelect: (id: string) => void;
}) {
  return <><h1>{title}</h1><FindingList findings={findings} onSelect={onSelect} /></>;
}

export function ReviewPage({ report }: { readonly report: Report }) {
  return (
    <>
      <h1>Needs review</h1>
      <p className="lead">{report.scan.hasColor
        ? 'These were marked as important, but this page has no explanation for them. Some may be harmless.'
        : 'This text has no colors, so these were picked by their wording. Some may be harmless, and others may be missing.'}</p>
      {report.review.map((group) => (
        <section key={group.lines[0]?.number}>
          <h2>{group.sectionTitle}</h2>
          <LineList label={group.sectionTitle} items={group.lines.map((line) => ({ line, sectionTitle: group.sectionTitle }))} />
        </section>
      ))}
    </>
  );
}

export function SectionsPage({ report }: { readonly report: Report }) {
  return (
    <>
      <h1>All sections</h1>
      {report.scan.sections.map((main) => (
        <section key={main.id}>
          <h2>{main.title}</h2>
          {allSections([main]).filter((s) => s.lines.some((l) => l.text.trim()) || s.notes.length > 0).map((s) => (
            <details key={s.id} className="section">
              <summary>{s.title}</summary>
              <LineList label={s.title} items={[...s.notes, ...s.lines].filter((l) => l.text.trim())
                .toSorted((a, b) => a.number - b.number).map((line) => ({ line, sectionTitle: s.title }))} />
            </details>
          ))}
        </section>
      ))}
    </>
  );
}

export function useListedLines(report: Report): readonly ListedLine[] {
  return useMemo(() => {
    const titles = new Map(allSections(report.scan.sections)
      .flatMap((s) => s.lines.map((line) => [line.number, s.title] as const)));
    return report.scan.lines.map((line) => ({ line, sectionTitle: titles.get(line.number) ?? '' }));
  }, [report]);
}

export function RawPage({ report }: { readonly report: Report }) {
  return <><h1>Raw output</h1><LineList items={useListedLines(report)} label="Raw output" /></>;
}

export function SearchPage({ report, query, onSelect }: FindingsProps & { readonly query: string }) {
  const lines = useListedLines(report);
  const needle = query.trim().toLowerCase();
  const matches = useMemo(
    // Masked text is searched so that results never confirm a hidden secret.
    () => lines.filter(({ line, sectionTitle }) => displayText(line, sectionTitle).masked.toLowerCase().includes(needle)),
    [lines, needle],
  );
  const findings = report.findings.filter((f) => `${f.title} ${f.meaning} ${f.impact}`.toLowerCase().includes(needle));
  return (
    <>
      <h1>Results for “{query.trim()}”</h1>
      {findings.length > 0 && <><h2>Findings</h2><FindingList findings={findings} onSelect={onSelect} /></>}
      {matches.length > 0 && <><h2>Lines in the scan</h2><LineList key={needle} items={matches} label="Matching lines" /></>}
      {findings.length + matches.length === 0 && <p className="notice">Nothing matched. Try a shorter word, such as a service or file name.</p>}
    </>
  );
}
