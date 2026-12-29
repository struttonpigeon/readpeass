import type { ReactNode } from 'react';
import type { Finding, Severity } from '../rules/types';
import { LineList } from './LineList';

export const SEVERITY_LABELS: Readonly<Record<Severity, string>> = {
  critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low',
};
const SEVERITY_ICONS: Readonly<Record<Severity, string>> = { critical: '▲', high: '◆', medium: '●', low: '○' };

export function SeverityTag({ severity }: { readonly severity: Severity }) {
  return (
    <span className={`tag ${severity}`}>
      <span aria-hidden="true">{SEVERITY_ICONS[severity]}</span> {SEVERITY_LABELS[severity]}
    </span>
  );
}

interface ListProps {
  readonly findings: readonly Finding[];
  readonly onSelect: (id: string) => void;
}

export function FindingList({ findings, onSelect }: ListProps) {
  return (
    <ul className="findings">
      {findings.map((finding) => (
        <li key={finding.id}>
          <button type="button" onClick={() => onSelect(finding.id)}>
            <SeverityTag severity={finding.severity} />
            <span className="finding-text">
              <strong>{finding.title}</strong>
              <span>{finding.meaning}</span>
            </span>
            {finding.evidence.length > 1 && <span className="count">{finding.evidence.length} places</span>}
          </button>
        </li>
      ))}
    </ul>
  );
}

function Part({ title, children }: { readonly title: string; readonly children: ReactNode }) {
  return <section><h2>{title}</h2>{children}</section>;
}

/** Rule text marks commands with backticks. */
function TextWithCode({ text }: { readonly text: string }) {
  return <p>{text.split('`').map((part, i) => (i % 2 === 1 ? <code key={i}>{part}</code> : part))}</p>;
}

interface DetailProps {
  readonly finding: Finding;
  readonly onBack: () => void;
}

export function FindingDetail({ finding, onBack }: DetailProps) {
  const items = finding.evidence.flatMap((e) => e.lines.map((line) => ({ line, sectionTitle: e.sectionTitle })));
  return (
    <article className="detail">
      <button type="button" className="back" onClick={onBack}>← Back</button>
      <h1>{finding.title}</h1>
      <p className="detail-meta">
        <SeverityTag severity={finding.severity} />
        <span>Possible issue. Check it before relying on it.</span>
      </p>
      <Part title="What it means"><p>{finding.meaning}</p></Part>
      <Part title="Why it matters"><p>{finding.impact}</p></Part>
      <Part title="What the scan found">
        <LineList items={items} label="Evidence from the scan" />
      </Part>
      <Part title="How to check"><TextWithCode text={finding.verify} /></Part>
      <Part title="How to fix"><p>{finding.fix}</p></Part>
      {(finding.links.length > 0 || finding.mitre.length > 0) && (
        <Part title="Learn more">
          <ul className="links">
            {finding.links.map((url) => (
              <li key={url}><a href={url} target="_blank" rel="noopener noreferrer">{url}</a></li>
            ))}
            {finding.mitre.length > 0 && <li>MITRE ATT&amp;CK: {finding.mitre.join(', ')}</li>}
          </ul>
        </Part>
      )}
    </article>
  );
}
