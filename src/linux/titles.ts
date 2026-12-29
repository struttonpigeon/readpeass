/** linPEAS section titles (source commit f96ba75), for when heading symbols are damaged. */
export const LINUX_MAIN_TITLES: readonly string[] = [
  'Basic information', 'System Information', 'Container', 'Cloud', 'Processes, Crons, Timers, Services and Sockets',
  'Network Information', 'Users Information', 'Software Information', 'Files with Interesting Permissions',
  'Other Interesting Files', 'API Keys Regex', 'Network Discovery',
];

export const LINUX_CHECK_TITLES: readonly string[] = [
  'Operative system', 'Sudo version', 'PATH', 'Date & uptime', 'Environment', 'Protections', 'Kernel Modules Information',
  'Kernel Exploit Registry', 'CVEs Check', 'Executing Linux Exploit Suggester', 'Unmounted file-system?', 'Container details',
  'Container related tools present (if any):', 'Container & breakout enumeration', 'Docker Container details',
  'LXD group and root-equivalent socket access', 'NFS writable export identity mapping (passive review)',
  'Running processes (cleaned)', 'Opened Files by processes', 'Processes with credentials in memory (root req)',
  'Check for vulnerable cron jobs', 'Cron jobs', 'System timers', 'Services and Service Files', 'Systemd Information',
  'Systemd PATH', 'Analyzing .socket files', 'Unix Sockets Analysis', 'D-Bus Analysis', 'D-Bus Configuration Files',
  'Interfaces', 'Hostname, hosts and DNS', 'Active Ports', 'Firewall Rules Analysis', 'My user', 'PGP Keys and Related Files',
  'Clipboard and Highlighted Text', "Checking 'sudo -l', sudoers files, and privileged Python paths",
  "Checking 'sudo -l', /etc/sudoers, and /etc/sudoers.d", 'Checking sudo tokens', 'Checking Pkexec and Polkit',
  'Doas/OpenDoas configuration and vulnerabilities', 'Superusers and UID 0 Users', 'Users with console', 'All users & groups',
  'Last Logons and Login History', 'Password policy', 'Useful software', 'Installed Compilers',
  'Searching mysql credentials and exec', 'MySQL version', 'Searching docker files (limit 70)', 'Searching ssl/ssh files',
  'SUID - Check easy privesc, exploits and write perms', 'SGID', 'Files with ACLs (limited to 50)', 'Capabilities',
  'Users with capabilities', 'Checking misconfigurations of ld.so', 'Files (scripts) in /etc/profile.d/',
  'Permissions in init, init.d, systemd, and rc.d', 'Searching root files in home dirs (limit 30)',
  'Readable files belonging to root and readable by me but not world readable',
  'Interesting writable files owned by me or writable by everyone (not in Home) (max 200)',
  'Interesting GROUP writable files (not in Home) (max 200)', 'Writable root-owned executables I can modify (max 200)',
  '.sh files in path', 'Unexpected in /opt (usually empty)', 'Unexpected in root', 'Backup folders', 'Backup files (limited 100)',
  'Mails (limit 50)', 'Searching passwords in history cmd', 'Searching passwords in history files',
  'Searching passwords in PHP files', 'Searching *password* or *credential* files in home (limit 70)',
  'Checking for TTY (sudo/su) passwords in audit logs', 'Searching passwords inside logs (limit 70)',
  'Searching possible password variables inside key folders (limit 140)',
  'Searching possible password in config files (if k8s secrets are found you need to read the file)',
];

export const LINUX_SUB_TITLES: readonly string[] = [
  'Cron jobs list', 'Active timers:', 'Active services:', 'Additional service files:', 'Additional timer files:',
  'Current shell capabilities', 'Processes with capability sets (non-zero CapEff/CapAmb, limit 40)', 'Active Ports (ss)',
  'Active Ports (netstat)', 'Possible private SSH keys were found!', 'Some certificates were found (out limited):',
  'Users with UID 0 in /etc/passwd', 'Users with sudo privileges in sudoers', 'Polkit Binary', 'Doas configuration rules',
  'Writable systemd drop-in directories for active root services', 'Hostname Information', 'Known Vulnerabilities',
];

/** Sections that print text from elsewhere, where nothing may be read as a prompt or a bare heading. */
export const LINUX_PRINTED_TEXT = /^(?:Clipboard and Highlighted Text|Searching passwords in history|Environment$|Checking all env variables)/i;
