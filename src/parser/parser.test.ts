import { describe, expect, test } from 'vitest';
import { SAMPLE_SCAN } from '../sample/sample';
import { decodeScan } from './decode';
import { allSections, parseScan } from './parse';
import { isRed } from './types';

const utf16 = (text: string, littleEndian: boolean, bom: boolean) => {
  const chars = (bom ? '\uFEFF' : '') + text;
  const view = new DataView(new ArrayBuffer(chars.length * 2));
  [...Array(chars.length).keys()].forEach((i) => view.setUint16(i * 2, chars.charCodeAt(i), littleEndian));
  return view.buffer;
};

describe('decodeScan', () => {
  const text = '╔══════════╣ Users\r\n  Current user: bob and some more plain text';

  test('reads UTF-8', () => {
    expect(decodeScan(new TextEncoder().encode(text).buffer).text).toBe(text);
  });
  test.each([
    ['little endian with a byte order mark', true, true],
    ['big endian with a byte order mark', false, true],
    ['little endian without one', true, false],
    ['big endian without one', false, false],
  ])('reads UTF-16 %s', (_name, littleEndian, bom) => {
    expect(decodeScan(utf16(text, littleEndian, bom)).text).toBe(text);
  });
  test('keeps headings readable from a DOS code page file', () => {
    const bytes = new Uint8Array([0xc9, 0xcd, 0xcd, 0xb9, 0x20, 0x55]);
    expect(decodeScan(bytes.buffer)).toEqual({ text: '╔══╣ U', encoding: 'ibm866' });
  });
  test('still reads UTF-8 when the scan was cut off inside a character', () => {
    const bytes = new TextEncoder().encode('╔══════════╣ Users\n═').slice(0, -1);
    const { text: decoded, encoding } = decodeScan(bytes.buffer);
    expect(encoding).toBe('utf-8');
    expect(decoded).toContain('╔══════════╣ Users');
  });
  test('accepts an empty file', () => {
    expect(decodeScan(new ArrayBuffer(0)).text).toBe('');
  });
});

describe('parseScan', () => {
  const scan = parseScan(SAMPLE_SCAN);
  const section = (title: string) => allSections(scan.sections).find((s) => s.title === title)!;

  test('nests checks under main sections in order', () => {
    expect(scan.sections.map((s) => s.title)).toEqual([
      'System Information', 'Users Information', 'Services Information',
      'Applications Information', 'Windows Credentials', 'Interesting files and registry',
    ]);
    expect(scan.sections[1]!.children.map((s) => s.title)).toContain('Users');
  });
  test('reads technique ids, including ones pushed to the next line', () => {
    expect(section('Checking WSUS').mitre).toEqual(['T1072', 'T1068']);
    expect(section('Enumerating machine and user certificate files').mitre).toEqual(['T1552.004']);
  });
  test('separates notes from results', () => {
    expect(section('Modifiable Services').notes).toHaveLength(1);
    expect(section('Modifiable Services').lines.some((l) => l.text.includes('╚'))).toBe(false);
  });
  test('recognises the active and disabled user colours', () => {
    const colors = section('Users').lines.flatMap((l) => l.segments.map((s) => s.color));
    expect(colors).toContain('cyan');
    expect(colors).toContain('blue');
  });
  test('carries colour over a message that spans lines', () => {
    const line = section('UAC Status').lines.find((l) => l.text.includes('Any local account'))!;
    expect(isRed(line)).toBe(true);
  });
  test('keeps both sections when a title repeats', () => {
    const repeated = parseScan('╔══════════╣ Same\none\n╔══════════╣ Same\ntwo');
    expect(repeated.sections.map((s) => s.lines[0]!.text)).toEqual(['one', 'two']);
  });
  test('reads the host summary', () => {
    expect(scan.host).toEqual({ name: 'DEMO-WS01', os: 'Microsoft Windows 10 Pro', user: 'bob' });
  });
  test('finds the same sections without colour', () => {
    const plain = parseScan(SAMPLE_SCAN.replace(/\x1b\[[0-9;]*m/g, ''));
    expect(plain.hasColor).toBe(false);
    expect(allSections(plain.sections).map((s) => s.title)).toEqual(allSections(scan.sections).map((s) => s.title));
  });
  test('marks text without headings as partial', () => {
    expect(parseScan('hello\nworld').sections.map((s) => s.partial)).toEqual([true]);
    expect(parseScan(' \n').sections).toEqual([]);
  });
});
