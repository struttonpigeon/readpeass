import { describe, expect, test } from 'vitest';
import { analyze } from '../rules/analyze';
import { SAMPLE_SCAN } from '../sample/sample';
import { allSections, parseScan } from './parse';
import { repairText } from './repair';

const ANSI = /\x1b\[[0-9;]*m/g;
const copied = SAMPLE_SCAN.replace(ANSI, '').replaceAll('\r\n', '\n');
const replaceBox = (text: string, map: Record<string, string>) => text.replace(/[═╔╣╚╠]/g, (c) => map[c]!);
const wrapAt = (text: string, width: number) =>
  text.split('\n').flatMap((line) => line.match(new RegExp(`.{1,${width}}`, 'g')) ?? ['']).map((line) => line.trimEnd()).join('\n');
const misread = (text: string, label: string) => {
  const bytes = new TextEncoder().encode(text);
  return new TextDecoder(label).decode(bytes);
};

const titlesOf = (text: string) => allSections(parseScan(text).sections).map((s) => s.title);
const idsOf = (text: string) => analyze(parseScan(text)).findings.map((f) => f.id);
const expectedTitles = titlesOf(copied);
const expectedIds = idsOf(copied);

/** Ways that real terminals and remote shells damage a copied scan. */
const DAMAGE: readonly [string, string][] = [
  ['box symbols shown as question marks', replaceBox(copied, { '═': '?', '╔': '?', '╣': '?', '╚': '?', '╠': '?' })],
  ['box symbols shown as replacement characters', replaceBox(copied, { '═': '\uFFFD', '╔': '\uFFFD', '╣': '\uFFFD', '╚': '\uFFFD', '╠': '\uFFFD' })],
  ['box symbols replaced by ASCII lookalikes', replaceBox(copied, { '═': '=', '╔': '+', '╣': '¦', '╚': '+', '╠': '¦' })],
  ['DOS characters read as Latin-1', replaceBox(copied, { '═': 'Í', '╔': 'É', '╣': '¹', '╚': 'È', '╠': 'Ì' })],
  ['UTF-8 read as Windows-1252', misread(copied, 'windows-1252')],
  ['UTF-8 read as CP437', replaceBox(copied, { '═': 'ΓòÉ', '╔': 'Γòö', '╣': 'Γòú', '╚': 'ΓòÜ', '╠': 'Γòá' })],
  ['UTF-8 read as CP850', replaceBox(copied, { '═': 'ÔòÉ', '╔': 'Ôòö', '╣': 'Ôòú', '╚': 'ÔòÜ', '╠': 'Ôòá' })],
  ['box symbols removed', replaceBox(copied, { '═': '', '╔': '', '╣': '', '╚': '', '╠': '' })],
  ['lines wrapped at 80 columns', wrapAt(copied, 80)],
  ['lines wrapped at 100 columns', wrapAt(copied, 100)],
  ['lines wrapped at 120 columns', wrapAt(copied, 120)],
  ['question marks and wrapping together', wrapAt(replaceBox(copied, { '═': '?', '╔': '?', '╣': '?', '╚': '?', '╠': '?' }), 120)],
  ['a blank line after every line', copied.replaceAll('\n', '\n\n')],
  ['doubled carriage returns', copied.replaceAll('\n', '\r\r\n')],
  ['trailing spaces up to the window width', copied.split('\n').map((l) => l.padEnd(200)).join('\n')],
  ['colour codes without their escape character', SAMPLE_SCAN.replaceAll('\x1b', '')],
  ['colour codes written as ^[', SAMPLE_SCAN.replaceAll('\x1b', '^[')],
  ['colour codes written as \\x1b', SAMPLE_SCAN.replaceAll('\x1b', '\\x1b')],
  ['shell prompts before and after', `*Evil-WinRM* PS C:\\Users\\bob> .\\winPEASany.exe\n${copied}\n*Evil-WinRM* PS C:\\Users\\bob> whoami\ndemo\\bob`],
];

describe('damaged pastes', () => {
  test.each(DAMAGE)('finds every section and issue despite %s', (_name, text) => {
    expect(titlesOf(text)).toEqual(expectedTitles);
    expect(idsOf(text)).toEqual(expectedIds);
  });
  test('restores colours from damaged codes', () => {
    expect(parseScan(SAMPLE_SCAN.replaceAll('\x1b', '')).hasColor).toBe(true);
  });
  test('rejoins a wrapped service entry into its original line', () => {
    const line = '    AcmeUpdater(Acme Corp - Acme Updater Service)[C:\\Program Files\\Acme Tools\\updater.exe] - Auto - Running - No quotes and Space detected';
    expect(repairText(wrapAt(copied, 80)).lines.map((l) => l.text)).toContain(line);
  });
  test('leaves an undamaged copy unchanged', () => {
    const { lines, rejoinedLines, restoredHeadings } = repairText(copied);
    expect(lines.map((l) => l.text)).toEqual(copied.split('\n').map((l) => l.trimEnd()));
    expect({ rejoinedLines, restoredHeadings }).toEqual({ rejoinedLines: 0, restoredHeadings: 0 });
  });
  test('ignores commands run after the scan', () => {
    const scan = parseScan('╔══════════╣ Users\n  Current user: bob\nC:\\Temp>type notes.txt\n  [!] password: x');
    expect(allSections(scan.sections).flatMap((s) => s.lines.map((l) => l.text))).toEqual(['  Current user: bob']);
  });
});

describe('incomplete pastes', () => {
  test('uses results above the first heading when the start is cut off', () => {
    const cut = copied.slice(copied.indexOf('    Both AlwaysInstallElevated'));
    expect(parseScan(cut).sections[0]!.partial).toBe(true);
    expect(idsOf(cut)).toContain('always-install-elevated');
  });
  test('recognises a few lines pasted without any heading', () => {
    expect(idsOf('    SeImpersonatePrivilege: SE_PRIVILEGE_ENABLED_BY_DEFAULT, SE_PRIVILEGE_ENABLED')).toEqual(['token-privileges']);
  });
  test('does not guess from general wording without a heading', () => {
    expect(idsOf('    C:\\Windows\\notes.txt\n    RegPerms: Users [Allow: AllAccess]\n    Password: x')).not.toContain('modifiable-service');
  });
  test('does not treat the banner as results', () => {
    expect(parseScan(SAMPLE_SCAN).sections.some((s) => s.partial)).toBe(false);
  });
  test('lists notable lines for review when colours are lost', () => {
    const { review } = analyze(parseScan('╔══════════╣ OEM privileged utilities & risky components\n  [!] DriverHub updater folder is writable\n  [-] None found'));
    expect(review.flatMap((g) => g.lines.map((l) => l.text))).toEqual(['  [!] DriverHub updater folder is writable']);
  });
});

test('stays fast on hostile lines', () => {
  const started = performance.now();
  for (const unit of ['=', '? ', '\\', 'â•', '[1;', 'password', ' (T1', '/p ', 'Í', '═════╣' + ' '.repeat(50_000), '╔═╣' + ' '.repeat(50_000) + 'x']) parseScan(unit.repeat(Math.ceil(100_000 / unit.length)));
  expect(performance.now() - started).toBeLessThan(2000);
});
