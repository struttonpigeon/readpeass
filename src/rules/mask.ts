import { FILE_SEARCH_LABEL, FILE_SEARCH_TITLE, REGISTRY_SEARCH_TITLE, SECRET_VARIABLE } from '../parser/ps1';
import { maskLinuxSecrets } from '../linux/mask';
import type { Line } from '../parser/types';
import { MASK } from './maskSymbol';

export { MASK };

/*
 * Best effort: hides the values most likely to be secrets. It cannot recognise every one.
 * Repeats are bounded because scan text is untrusted and may contain very long lines.
 */
const VALUE = String.raw`(?:"[^"]*"|'[^']*'|[^\s"']\S*)`;

/** Settings and privilege names that contain words like "token" but hold no secret. */
const PLAIN_VALUE = String.raw`(?!(?:SE_PRIVILEGE|DISABLED|ENABLED|not set|true|false|\d{1,3}\s*$))`;
const LABELLED_SECRET = new RegExp(
  String.raw`((?:password|passwd|passphrase|pass|pwd|psk|secret|api_?key|access_?key|token|hash|authorization|key content)\w{0,40}["']?\s{0,60}[:=]\s{0,60})(?=\S)${PLAIN_VALUE}.+$`, 'i',
);
const XML_SECRET = /(<(?:\w{1,20}:)?(?:\w{0,40}password\w{0,40}|value)>)([^<]+)(?=<|$)/gi;
const XML_ATTRIBUTE_SECRET = /(password\w{0,40}=")([^"]+)(?="|$)/gi;
const XML_SETTING_SECRET = /(key="[^"]{0,80}(?:password|pwd|secret|token)[^"]{0,80}"\s{1,20}value=")([^"]+)(?="|$)/gi;
const URL_SECRET = /(\/\/[^/\s:@]{0,200}:)([^/\s@]{1,200})(?=@)/g;
/** "https://<token>@host", where the user name is the secret. */
const URL_TOKEN = /(\/\/)[^/\s:@]{8,200}(?=(?::(?:x-oauth-basic|x-access-token)?)?@)/g;
/** Keys and tokens with a recognisable shape: GitHub, GitLab, Slack, AWS, Google, npm and signed web tokens. */
const TOKEN = /\b(?:gh[pousr]_\w{8,}|github_pat_\w{8,}|glpat-[\w-]{8,}|xox[abeprs]-[\w-]{8,}|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[\w-]{20,}|sk-[\w-]{20,}|npm_\w{20,}|eyJ[\w-]{8,}\.[\w-]{4,}[\w.-]*)/g;
const BEARER = /(\bBearer\s+)[\w.~+/=-]{4,}/gi;
/** Web app settings: define('DB_PASSWORD', 'x') and mysqli_connect('host', 'user', 'x'). */
const CODE_SETTING = /(\bdefine\s{0,5}\(\s{0,5}["'][^"']{0,60}(?:PASS|KEY|SECRET|SALT|TOKEN)[^"']{0,60}["']\s{0,5},\s{0,5})(?:"[^"]*"|'[^']*')/gi;
const CODE_CONNECTION = /(\b(?:mysqli?_(?:real_)?connect|new\s{1,5}(?:mysqli|PDO))\s{0,5}\((?:[^,()]{1,100},){2}\s{0,5})(?:"[^"]*"|'[^']*')/gi;
/** A shell history line, whichever section it is in. */
const HISTORY_LINE = /^(\/[^:]{1,300}[_.]history:).+$/;
/** Text after the start of a key on the same line, as in a one-line setting. */
const KEY_ON_ONE_LINE = /(-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----)(?=.*\S).+$/;
const NT_HASH = /\b[a-f0-9]{32}(?::[a-f0-9]{32})?\b/gi;
const NTLM_RESPONSE = /[^\s:]{1,128}::[^\s:]{0,128}:[0-9a-f:]{16,}/gi;

/** Passwords given on command lines, each captured as (what comes before)(the value). */
const PASSWORD_SWITCH = new RegExp(String.raw`((?:^|\s)[-/](?:p|pw|pass|password|pwd|rp)(?:[:=]|\s+))${VALUE}`, 'gi');
const COMMAND_SECRETS: readonly RegExp[] = [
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
  return maskCommon(text.replace(PASSWORD_SWITCH, `$1${MASK}`));
}

/** Hides secrets whose shape is the same on Windows and Linux. */
function maskCommon(text: string): string {
  const patterns = [
    KEY_ON_ONE_LINE, HISTORY_LINE, XML_ATTRIBUTE_SECRET, XML_SETTING_SECRET, XML_SECRET, URL_TOKEN, URL_SECRET,
    CODE_SETTING, CODE_CONNECTION, BEARER, ...COMMAND_SECRETS,
    ...(NET_USE.test(text) ? [NET_USE_SECRET] : []), LABELLED_SECRET,
  ];
  return patterns
    .reduce((result, pattern) => result.replace(pattern, `$1${MASK}`), text)
    .replace(TOKEN, MASK)
    .replace(NTLM_RESPONSE, MASK)
    .replace(NT_HASH, MASK);
}

/** Some scans hold lines of millions of characters, which browsers can't draw. */
const MAX_SHOWN_LENGTH = 2000;
/** Secrets are found in a longer piece, so that cutting a line never cuts a secret in half. */
const MAX_MASKED_LENGTH = 20_000;

function maskFor(line: Line, sectionTitle: string): string {
  const text = line.text.slice(0, MAX_MASKED_LENGTH);
  return line.tool === 'linpeas' ? maskLinuxSecrets(text, sectionTitle, maskCommon) : maskSecrets(text, sectionTitle);
}

export interface DisplayText {
  readonly original: string;
  readonly masked: string;
}

/** The text to show for a line, with and without its secrets. */
export function displayText(line: Line, sectionTitle: string): DisplayText {
  const { length } = line.text;
  const clip = (text: string): string =>
    (length > MAX_SHOWN_LENGTH ? `${text.slice(0, MAX_SHOWN_LENGTH)}… (${length.toLocaleString()} characters in total)` : text);
  const masked = line.continuesSecret ? MASK : maskFor(line, sectionTitle);
  return { original: clip(line.text), masked: clip(masked) };
}
