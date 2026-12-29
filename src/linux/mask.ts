import { MASK } from '../rules/maskSymbol';

/*
 * Best effort, like rules/mask.ts. Repeats are bounded because scan text is untrusted.
 * linPEAS prints many commands, so only programs known to take a password after "-p" count here.
 */
const QUOTED = String.raw`"[^"]*"|'[^']*'`;
const VALUE = String.raw`(?:${QUOTED}|[^\s"']\S*)`;

/** Password hashes from /etc/shadow, web apps, htpasswd files and databases. */
const PASSWORD_HASH = /(?:\{(?:S?SHA\d{0,3}|MD5|CRYPT|SSHA)\}|\$(?:1|2[abxy]?|5|6|7|y|gy|apr1|P|H)\$)[^\s:'"]{8,}|\*[A-F0-9]{40}\b/g;
/** A 13-character DES hash in the second field of a passwd line. */
const OLD_HASH = /^([\w.-]{1,32}:)[./A-Za-z0-9]{13}(?=:)/;
/** The middle of a printed key or certificate, but not a long file path. */
const ENCODED_LINE = /^\s*(?!\/(?:[\w.+-]{1,40}\/){2})[A-Za-z0-9+/]{60,}={0,2}\s*$/;

const PATTERNS: readonly RegExp[] = [
  // Settings such as "requirepass x" that put the secret last, without "=" or ":".
  new RegExp(String.raw`((?<![/\w-])(?:requirepass|masterauth|bindpw|psk|passphrase|rocommunity|rwcommunity|password|passwd|identified by)\s+)${VALUE}\s*;?$`, 'i'),
  new RegExp(String.raw`(\b(?:mysql|mysqldump|mysqladmin|mariadb)\b[^|;]{0,300}?\s-p)${VALUE}`, 'gi'),
  new RegExp(String.raw`(\bsshpass\s+-p\s*)${VALUE}`, 'gi'),
  new RegExp(String.raw`(\s--?(?:password|passwd|pass|passphrase)(?:=|\s+))${VALUE}`, 'gi'),
  new RegExp(String.raw`(\b(?:echo|printf)\s+(?:-\w+\s+)?)${VALUE}(?=\s*\|\s*(?:sudo|su|chpasswd|passwd)\b)`, 'gi'),
  new RegExp(String.raw`(<<<\s*)${VALUE}`, 'g'),
  new RegExp(String.raw`(\bopenssl\s+passwd\s+(?:-\w+\s+){0,5})${VALUE}`, 'gi'),
  /(\bsqlplus\s+[^\s/]{1,64}\/)[^\s@]+/gi,
  // .pgpass: host:port:database:user:password
  /^((?:\/[^:\s]{1,200}:)?[^:\s]{1,100}:(?:\d{1,5}|\*):[^:\s]{1,100}:[^:\s]{1,100}:)\S+$/,
];

/** Labels that linPEAS prints itself inside sections that otherwise hold raw text. */
const RAW_SECTION = /^(?:Clipboard and Highlighted Text|Searching passwords in history cmd|Checking for TTY)/i;
const RAW_SECTION_LABEL = /^(?:Using \w+:|Clipboard:|Highlighted text:|.{0,40}Not Found)$/i;
const HISTORY_SECTION = /^Searching passwords in history files/i;
const HISTORY_SECTION_LINE = /^(\/[^:]{1,300}:).*$/;
const ENVIRONMENT_SECTION = /^(?:Environment$|Checking all env variables)/i;
const ENVIRONMENT_SECRET = /^((?!(?:OLD)?PWD=)\w{0,80}(?:PASS|PWD|SECRET|TOKEN|KEY|CRED|(?<!X)AUTH(?!_SOCK)|_PAT(?=[_=]))\w{0,80}=).+$/i;
const WORKING_FOLDER = /^(?:OLD)?PWD=/;
const SUDO_SECTION = /^Checking 'sudo -l'/i;
/** "(root) NOPASSWD: /usr/bin/vim" is a rule about passwords, not a password. */
const SUDO_RULE = /^\s*(?:[%\w.-]{1,64}\s+\S{1,64}\s*=\s*)?\([^)]{1,60}\)\s/;

export function maskLinuxSecrets(text: string, sectionTitle: string, maskCommon: (text: string) => string): string {
  if (!text.trim()) return text;
  if (SUDO_SECTION.test(sectionTitle) && SUDO_RULE.test(text)) return text;
  if (RAW_SECTION.test(sectionTitle)) return RAW_SECTION_LABEL.test(text) ? text : MASK;
  if (HISTORY_SECTION.test(sectionTitle)) {
    return HISTORY_SECTION_LINE.test(text) ? text.replace(HISTORY_SECTION_LINE, `$1${MASK}`) : MASK;
  }
  if (ENVIRONMENT_SECTION.test(sectionTitle)) {
    if (WORKING_FOLDER.test(text)) return text;
    if (ENVIRONMENT_SECRET.test(text)) return text.replace(ENVIRONMENT_SECRET, `$1${MASK}`);
  }
  if (ENCODED_LINE.test(text)) return MASK;
  const masked = [OLD_HASH, ...PATTERNS].reduce((result, pattern) => result.replace(pattern, `$1${MASK}`), text);
  return maskCommon(masked.replace(PASSWORD_HASH, MASK));
}

