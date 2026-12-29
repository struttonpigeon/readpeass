import { FILE_SEARCH_LABEL, FILE_SEARCH_TITLE, REGISTRY_SEARCH_TITLE, SECRET_VARIABLE } from '../parser/ps1';
import type { Line } from '../parser/types';

export const MASK = '••••••••';

/*
 * Best effort: hides the values most likely to be secrets. It cannot recognise every one.
 * Repeats are bounded because scan text is untrusted and may contain very long lines.
 */
const VALUE = String.raw`(?:"[^"]*"|'[^']*'|[^\s"']\S*)`;

/** Settings and privilege names that contain words like "token" but hold no secret. */
const PLAIN_VALUE = String.raw`(?!(?:SE_PRIVILEGE|DISABLED|ENABLED|not set|true|false|\d{1,3}\s*$))`;
const LABELLED_SECRET = new RegExp(
  String.raw`((?:password|passwd|passphrase|pass|pwd|secret|api_?key|access_?key|token|hash|key content)\w{0,40}["']?\s{0,60}[:=]\s{0,60})(?=\S)${PLAIN_VALUE}.+$`, 'i',
);
const XML_SECRET = /(<(?:\w{1,20}:)?(?:\w{0,40}password\w{0,40}|value)>)([^<]+)(?=<|$)/gi;
const XML_ATTRIBUTE_SECRET = /(password\w{0,40}=")([^"]+)(?="|$)/gi;
const XML_SETTING_SECRET = /(key="[^"]{0,80}(?:password|pwd|secret|token)[^"]{0,80}"\s{1,20}value=")([^"]+)(?="|$)/gi;
const URL_SECRET = /(\/\/[^/\s:@]{1,200}:)([^/\s@]{1,200})(?=@)/g;
const NT_HASH = /\b[a-f0-9]{32}(?::[a-f0-9]{32})?\b/gi;
const NTLM_RESPONSE = /[^\s:]{1,128}::[^\s:]{0,128}:[0-9a-f:]{16,}/gi;

/** Passwords given on command lines, each captured as (what comes before)(the value). */
const COMMAND_SECRETS: readonly RegExp[] = [
  new RegExp(String.raw`((?:^|\s)[-/](?:p|pw|pass|password|pwd|rp)(?:[:=]|\s+))${VALUE}`, 'gi'),
  new RegExp(String.raw`(\s(?:-u|--user)\s+[^\s:]{1,128}:)${VALUE}`, 'gi'),
  new RegExp(String.raw`(\bnet1?(?:\.exe)?"?\s+user\s+[^\s/]\S*\s+)(?!/)${VALUE}`, 'gi'),
  new RegExp(String.raw`(\bConvertTo-SecureString\s+(?:-String\s+)?)(?!-)${VALUE}`, 'gi'),
];
const NET_USE = /\bnet1?(?:\.exe)?"?\s+use\b/i;
const NET_USE_SECRET = new RegExp(String.raw`(\s(?:\\\\|/user:)\S+\s+)(?!/)${VALUE}`, 'gi');

const EMPTY_RESULT = /^\s*Not Found\s*$/i;
const REFERENCE_LINK = /^https:\/\/(?:book\.)?hacktricks\.wiki\/\S*$/;
/** Sections that print raw values, with the only lines there that winPEAS writes itself. */
const RAW_SECTIONS: readonly (readonly [RegExp, RegExp])[] = [
  [/^Unattend Files/i, /^\s*[a-z]:\\[^=:"']*$/i],
  [/^PowerShell History/i, /^=\|\| (?:PowerShell|AppData|To see all history)|^Default transcripts found at /],
  [/^Putty Stored Credentials/i, /^Key: |^No putty |^[\w ]{1,60} :$/],
  [/^(Clipboard text|Additonal Winlogon|OpenVPN Credentials|UWP PasswordVault)/i, REFERENCE_LINK],
  [/^Looking for possible regs with creds/i, /:/],
  [FILE_SEARCH_TITLE, FILE_SEARCH_LABEL],
];
/** The key is worth showing, but its last part and value can't be told apart. */
const REGISTRY_HIT = /^(Possible Password Found: HKEY_\w{1,30}(?:\\[^\\\s]{1,100}){0,2}\\).*$/;
const REGISTRY_LABEL = /^(?:Key: |Finished |This will take)/;

const WIFI_SECTION = /^Looking for saved Wifi credentials/i;
/** The netsh fallback prints "network name : password". */
const WIFI_SECRET = /^((?![\s']*SSID\b)[^:]{0,200}:\s*)\S.*$/i;
const ENVIRONMENT_SECTION = /^ENVIRONMENT VARIABLES/i;

export function maskSecrets(text: string, sectionTitle = ''): string {
  if (!text.trim() || EMPTY_RESULT.test(text)) return text;
  const ownText = RAW_SECTIONS.find(([section]) => section.test(sectionTitle))?.[1];
  if (ownText && !ownText.test(text)) return MASK;
  if (REGISTRY_SEARCH_TITLE.test(sectionTitle) && !REGISTRY_LABEL.test(text)) {
    return REGISTRY_HIT.test(text) ? text.replace(REGISTRY_HIT, `$1${MASK}`) : MASK;
  }
  if (WIFI_SECTION.test(sectionTitle)) return text.replace(WIFI_SECRET, `$1${MASK}`);
  const variable = ENVIRONMENT_SECTION.test(sectionTitle) ? SECRET_VARIABLE.exec(text)?.[0] : undefined;
  if (variable) return `${variable}${/^\s+/.exec(text.slice(variable.length))?.[0] ?? ' '}${MASK}`;
  const patterns = [
    XML_ATTRIBUTE_SECRET, XML_SETTING_SECRET, XML_SECRET, URL_SECRET, ...COMMAND_SECRETS,
    ...(NET_USE.test(text) ? [NET_USE_SECRET] : []), LABELLED_SECRET,
  ];
  return patterns
    .reduce((result, pattern) => result.replace(pattern, `$1${MASK}`), text)
    .replace(NTLM_RESPONSE, MASK)
    .replace(NT_HASH, MASK);
}

/** Some scans hold lines of millions of characters, which browsers can't draw. */
const MAX_SHOWN_LENGTH = 2000;
/** Secrets are found in a longer piece, so that cutting a line never cuts a secret in half. */
const MAX_MASKED_LENGTH = 20_000;

export interface DisplayText {
  readonly original: string;
  readonly masked: string;
}

/** The text to show for a line, with and without its secrets. */
export function displayText(line: Line, sectionTitle: string): DisplayText {
  const { length } = line.text;
  const clip = (text: string): string =>
    (length > MAX_SHOWN_LENGTH ? `${text.slice(0, MAX_SHOWN_LENGTH)}… (${length.toLocaleString()} characters in total)` : text);
  const masked = line.continuesSecret ? MASK : maskSecrets(line.text.slice(0, MAX_MASKED_LENGTH), sectionTitle);
  return { original: clip(line.text), masked: clip(masked) };
}
