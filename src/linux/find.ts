import type { Line, Scan } from '../parser/types';
import { hasPasswordValue } from '../rules/fileSearch';
import { sectionsNamed } from '../rules/match';
import type { Evidence } from '../rules/types';

export const SAFE_WORDING = /\bnot (?:vulnerable|applicable|reachable|affected)|outside known affected|^\s*═?╣?\s*No\b|Not Found$/i;

/** Files that came with software, whose keys and passwords are examples or tests. */
export const INSTALLED = /\/(?:site|dist)-packages\/|\/node_modules\/|\/gems\/|\/tests?\/|\/\.cache\/|\/plugins\/|^(?:-\S+\s.*\s)?\/(?:usr\/(?:share|lib|src)|snap|lib)\//;

const LEAD = /^\s*(?:└─|[?+=\uFFFD-]{2})\s+[A-Z_]{4,40}:/;

/** Problems printed as "└─ WRITABLE_FILE: ..." under the service, timer or job they belong to. */
export const leadsIn = (title: RegExp, pattern: RegExp) => (scan: Scan): Evidence[] =>
  sectionsNamed(scan, title).flatMap((section) => {
    const groups = new Map<Line, Line[]>();
    let owner: Line | undefined;
    for (const line of section.lines) {
      if (!LEAD.test(line.text)) owner = line;
      else if (owner && pattern.test(line.text)) {
        const group = groups.get(owner);
        if (group) group.push(line);
        else groups.set(owner, [owner, line]);
      }
    }
    return [...groups.values()].map((lines) => ({ sectionTitle: section.title, lines }));
  });

const PASSWORD_SECTIONS = /^(?:Searching passwords in PHP|Searching possible password|Searching passwords inside logs|PHP mysqli|Analyzing .+ Files\b)/i;
const LISTING = /^[-l][rwxsStT-]{9}[.+]?\s/;
const PACKAGE_LOG = /\/(?:dpkg|apt|yum|dnf|pacman)\b[^:]*:/;
const COMMENT = /^\s*[#;]/;

/** Settings that hold a password, each with the file listing printed above it. */
export const passwordLines = (scan: Scan): Evidence[] =>
  sectionsNamed(scan, PASSWORD_SECTIONS).filter((section) => !section.partial).flatMap((section) => {
    let file: Line | undefined;
    return section.lines.flatMap((line) => {
      if (LISTING.test(line.text)) file = line;
      else if (!line.continuesSecret && !COMMENT.test(line.text) && !PACKAGE_LOG.test(line.text)
        && !INSTALLED.test(line.text) && !(file && INSTALLED.test(file.text)) && hasPasswordValue(line.text)) {
        return [{ sectionTitle: section.title, lines: file ? [file, line] : [line] }];
      }
      return [];
    });
  });

const HISTORY = /^Searching passwords in history/i;
const HISTORY_FILE = /^(\/[^:]*(?:_|\.)history):(.*)$/;
const HISTORY_SECRET = /passw|\bpwd=|secret|token=|sshpass|sudo -S|\s-p['"]?[^\s-]|:\/\/[^/\s:@]{0,100}:[^@\s]{1,200}@|identified by/i;

/** Commands that look like they held a password; plain "sudo" lines are matched by linPEAS too. */
export const historyLines = (scan: Scan): Evidence[] =>
  sectionsNamed(scan, HISTORY).filter((section) => !section.partial).flatMap((section) =>
    section.lines
      .filter(({ text }) => {
        const [, , command] = HISTORY_FILE.exec(text) ?? [];
        return HISTORY_SECRET.test(command ?? (text.startsWith('/') ? '' : text));
      })
      .map((line) => ({ sectionTitle: section.title, lines: [line] })));

/** Lines in password searches that no rule reports, so that the page can say how many there were. */
export const countPasswordLines = (scan: Scan): number =>
  [PASSWORD_SECTIONS, HISTORY].flatMap((title) => sectionsNamed(scan, title))
    .filter((section) => !section.partial && !/^Analyzing/.test(section.title))
    .flatMap((section) => section.lines).filter((line) => line.text.trim()).length;
