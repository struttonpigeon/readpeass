// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { App } from './App';

const SECRET = 'Example-Passw0rd!';
const button = (name: string | RegExp) => screen.getByRole('button', { name });
const pageText = () => document.body.textContent ?? '';
const openExample = async () => {
  fireEvent.click(button('Try an example'));
  await screen.findByRole('heading', { name: 'Start here' });
};
const chooseFile = (file: File) =>
  fireEvent.change(screen.getByLabelText('Choose a scan file'), { target: { files: [file] } });

beforeEach(() => {
  window.scrollTo = vi.fn();
  render(<App />);
});
afterEach(cleanup);

describe('opening a scan', () => {
  test('explains when a file is not a winPEAS scan', async () => {
    chooseFile(new File(['hello'], 'notes.txt'));
    expect((await screen.findByRole('alert')).textContent).toContain('No winPEAS results');
  });
  test('explains when a file is empty', async () => {
    chooseFile(new File([''], 'out.txt'));
    expect((await screen.findByRole('alert')).textContent).toContain('empty');
  });
  test('refuses files that are too large', async () => {
    const file = new File(['x'], 'big.txt');
    Object.defineProperty(file, 'size', { value: 301 * 1024 * 1024 });
    chooseFile(file);
    expect((await screen.findByRole('alert')).textContent).toContain('300 MB');
  });
  test('opens a dropped file, and says when nothing was recognized', async () => {
    const file = new File(['╔══════════╣ Users\n  Current user: bob'], 'out.txt');
    fireEvent.drop(screen.getByLabelText('winPEAS output'), { dataTransfer: { files: [file], types: ['Files'] } });
    await screen.findByRole('heading', { name: 'Start here' });
    expect(pageText()).toContain('doesn’t prove the computer is secure');
  });
  test('opens pasted text', async () => {
    fireEvent.change(screen.getByLabelText('winPEAS output'), { target: { value: '╔══════════╣ Wdigest\n Wdigest is active' } });
    fireEvent.click(button('Show results'));
    expect(await screen.findByText('Windows keeps sign-in passwords in memory')).toBeTruthy();
  });
  test('treats scan content as text, never as HTML', async () => {
    chooseFile(new File(['╔══════════╣ Users\n<img src=x onerror=alert(1)>'], 'out.txt'));
    await screen.findByRole('heading', { name: 'Start here' });
    fireEvent.click(button('Raw output'));
    expect(document.querySelector('img')).toBeNull();
    expect(pageText()).toContain('<img src=x');
  });
});

describe('reading a scan', () => {
  beforeEach(openExample);

  test('shows a finding with its explanation, and keeps the secret hidden until asked', () => {
    fireEvent.click(button(/Automatic sign-in password/));
    expect(screen.getByRole('heading', { name: 'How to fix' })).toBeTruthy();
    expect(pageText()).not.toContain(SECRET);
    fireEvent.click(button('Show secrets'));
    expect(pageText()).toContain(SECRET);
    fireEvent.click(button('← Back'));
    expect(screen.getByRole('heading', { name: 'Start here' })).toBeTruthy();
  });
  test.each(['Raw output', 'All sections', 'Needs review', 'Passwords'])('never shows secrets on "%s"', (name) => {
    fireEvent.click(button(new RegExp(`^${name}`)));
    expect(screen.getByRole('heading', { level: 1, name })).toBeTruthy();
    expect(pageText()).not.toContain(SECRET);
    expect(pageText()).not.toContain('example-wifi-key');
  });
  test('searches findings and lines, and does not reveal secrets', async () => {
    const search = screen.getByLabelText('Search the scan');
    fireEvent.change(search, { target: { value: 'BackupAgent' } });
    await waitFor(() => expect(screen.getByRole('region', { name: 'Matching lines' }).textContent).toContain('BackupAgent'));
    fireEvent.change(search, { target: { value: SECRET } });
    expect(await screen.findByText(/Nothing matched/)).toBeTruthy();
  });
  test('hides secrets again when the search changes', async () => {
    const search = screen.getByLabelText('Search the scan');
    fireEvent.change(search, { target: { value: 'Default' } });
    await screen.findByRole('region', { name: 'Matching lines' });
    fireEvent.click(button('Show secrets'));
    expect(pageText()).toContain(SECRET);
    fireEvent.change(search, { target: { value: 'password' } });
    await waitFor(() => expect(pageText()).not.toContain(SECRET));
  });
  test('keeps focus in the search box when typing from a finding', () => {
    fireEvent.click(button(/Automatic sign-in password/));
    const search = screen.getByLabelText('Search the scan');
    search.focus();
    fireEvent.change(search, { target: { value: 'a' } });
    expect(document.activeElement).toBe(search);
  });
  test('copies what is shown, with secrets hidden', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    fireEvent.click(button(/Automatic sign-in password/));
    fireEvent.click(button('Copy'));
    expect(await screen.findByText('Copied')).toBeTruthy();
    expect(writeText.mock.calls[0]![0]).not.toContain(SECRET);
  });
  test('starts again with an empty box', () => {
    fireEvent.click(button('New scan'));
    expect(screen.getByLabelText<HTMLTextAreaElement>('winPEAS output').value).toBe('');
  });
  test('keeps earlier text when adding more output', () => {
    fireEvent.click(button('Add more output'));
    expect(screen.getByLabelText<HTMLTextAreaElement>('winPEAS output').value).toContain('DEMO-WS01');
  });
});

test('reads output added after a scan that ended inside another section', async () => {
  const type = (value: string) => fireEvent.change(screen.getByLabelText('winPEAS output'), { target: { value } });
  type('=========|| UAC Settings\nEnableLUA value not equal to 1\n\n=========|| Registry Password Check\nThis will take some time');
  fireEvent.click(button('Show results'));
  await screen.findByText('User Account Control is turned off');
  fireEvent.click(button('Add more output'));
  type(`${screen.getByLabelText<HTMLTextAreaElement>('winPEAS output').value}╔══════════╣ Wdigest\n Wdigest is active`);
  fireEvent.click(button('Show results'));
  expect(await screen.findByText('Windows keeps sign-in passwords in memory')).toBeTruthy();
  expect(screen.getByText('User Account Control is turned off')).toBeTruthy();
});
