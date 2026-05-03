# CTF Toolkit

> A collection of focused Python scripts to automate reconnaissance and enumeration tasks in CTF environments (HackTheBox, TryHackMe, etc.)

---

## Structure

```
ctf-toolkit/
├── recon/
│   └── nmap_scan.py      # Nmap wrapper with scan profiles
├── web/
│   └── dir_fuzz.py       # Gobuster / ffuf wrapper
├── utils/
│   └── port_parser.py    # Parse Nmap XML → clean report + CTF hints
├── output/               # Auto-created — scan results saved here
└── requirements.txt
```

---

## Scripts

### `recon/nmap_scan.py` — Nmap Wrapper

Predefined scan profiles for CTF scenarios.

```bash
# Quick scan (default)
python3 recon/nmap_scan.py 10.10.10.5

# Full port scan, save output
python3 recon/nmap_scan.py 10.10.10.5 -p full -s

# Vulnerability scripts
python3 recon/nmap_scan.py 10.10.10.5 -p vuln

# List all profiles
python3 recon/nmap_scan.py --list-profiles
```

| Profile   | Description                      |
| --------- | -------------------------------- |
| `quick`   | Top 1000 ports, -sV, T4          |
| `full`    | All 65535 ports, --min-rate=5000 |
| `stealth` | SYN scan T2 (requires root)      |
| `vuln`    | NSE vuln scripts                 |
| `udp`     | Top 200 UDP ports                |
| `os`      | OS detection + traceroute        |

---

### `web/dir_fuzz.py` — Directory Fuzzer

Wraps gobuster and ffuf with CTF-ready wordlist presets.

```bash
# Default (gobuster, common wordlist)
python3 web/dir_fuzz.py http://10.10.10.5

# Use ffuf with medium wordlist, save results
python3 web/dir_fuzz.py http://10.10.10.5 -t ffuf -w medium -s

# Custom extensions
python3 web/dir_fuzz.py http://10.10.10.5 -x php,txt,bak

# List available wordlist presets
python3 web/dir_fuzz.py --list-wordlists
```

| Preset     | Wordlist                                |
| ---------- | --------------------------------------- |
| `common`   | dirb/common.txt                         |
| `medium`   | dirbuster/directory-list-2.3-medium.txt |
| `big`      | dirbuster/directory-list-2.3-big.txt    |
| `raft-med` | seclists/raft-medium-directories.txt    |

---

### `utils/port_parser.py` — Nmap XML Parser

Parses Nmap `-oX` output into a clean table with CTF attack hints per service.

```bash
# Parse and display
python3 utils/port_parser.py output/scan.xml

# With attack hints per port
python3 utils/port_parser.py output/scan.xml --hints

# Save parsed report
python3 utils/port_parser.py output/scan.xml --hints -s
```

**Example output with `--hints`:**

```
  PORT     PROTO  SERVICE      VERSION
  --------------------------------------------------------
  22       tcp    ssh          OpenSSH 7.9
    └─ 💡 SSH — check version, try default creds or key-based auth
  80       tcp    http         Apache httpd 2.4.38
    └─ 💡 HTTP — run dir_fuzz.py, check source, headers, robots.txt
  445      tcp    microsoft-ds
    └─ 💡 SMB — smbclient -L //<ip> | crackmapexec smb <ip>
```

---

## Requirements

```bash
# System tools
sudo apt install nmap gobuster ffuf

# Wordlists
sudo apt install wordlists seclists
sudo gunzip /usr/share/wordlists/rockyou.txt.gz
```

No Python dependencies — uses stdlib only.

---

## Typical CTF Workflow

```bash
# 1. Quick recon
python3 recon/nmap_scan.py 10.10.10.5 -p quick -s

# 2. Parse results with hints
python3 utils/port_parser.py output/10_10_10_5_quick_*.xml --hints

# 3. If HTTP found — directory fuzz
python3 web/dir_fuzz.py http://10.10.10.5 -w medium -s

# 4. Full port scan in background
python3 recon/nmap_scan.py 10.10.10.5 -p full -s
```

---

---

### `utils/hash_id.py` — Hash Identifier & Cracker

Identifies hash type by regex and launches hashcat or john automatically.

```bash
# Identify only
python3 utils/hash_id.py 5f4dcc3b5aa765d61d8327deb882cf99

# Identify + crack with hashcat (rockyou default)
python3 utils/hash_id.py <hash> --crack

# Use john instead
python3 utils/hash_id.py <hash> --crack --tool john

# Force hashcat mode + custom wordlist
python3 utils/hash_id.py <hash> --crack --mode 1800 --wordlist /path/to/list.txt

# With rules
python3 utils/hash_id.py <hash> --crack --rules /usr/share/hashcat/rules/best64.rule
```

Supports: MD5, SHA-1/256/512, bcrypt, MD5-Crypt, SHA-Crypt, NTLM, WordPress (phpass), MySQL, Django, LM, DES, Apache MD5, and more.

---

### `utils/reverse_shell_gen.py` — Reverse Shell Generator

Generates ready-to-paste reverse shell one-liners + listener commands + shell upgrade tips.

```bash
# Default (bash-tcp)
python3 utils/reverse_shell_gen.py 10.10.14.5 4444

# Specific shell type
python3 utils/reverse_shell_gen.py 10.10.14.5 4444 -s nc-mkfifo
python3 utils/reverse_shell_gen.py 10.10.14.5 4444 -s powershell
python3 utils/reverse_shell_gen.py 10.10.14.5 4444 -s python3-b64

# Generate ALL shells at once
python3 utils/reverse_shell_gen.py 10.10.14.5 4444 -s all

# List available shell types
python3 utils/reverse_shell_gen.py --list
```

| Shell type         | Description                       |
| ------------------ | --------------------------------- |
| `bash-tcp`         | Bash /dev/tcp redirect            |
| `bash-udp`         | Bash /dev/udp redirect            |
| `nc-mkfifo`        | Netcat + mkfifo (most compatible) |
| `nc-e`             | Netcat with -e flag               |
| `python3`          | Python 3 socket                   |
| `python3-b64`      | Python 3 base64-encoded           |
| `php-exec`         | PHP exec()                        |
| `php-passthru`     | PHP passthru() (exec disabled)    |
| `powershell`       | PowerShell encoded (Windows)      |
| `powershell-plain` | PowerShell plain                  |
| `ruby`             | Ruby TCP                          |
| `perl`             | Perl socket                       |
| `socat`            | Socat fully interactive PTY       |
| `awk`              | AWK /inet                         |
| `lua`              | Lua socket                        |

Also prints listener commands (nc, rlwrap, socat, pwncat) and shell upgrade tips automatically.

---

---

### `web/lfi_tester.py` — LFI / Path Traversal Fuzzer

```bash
# Scan
python3 web/lfi_tester.py http://10.10.10.5/page.php -p file

# save out
python3 web/lfi_tester.py http://10.10.10.5/page.php -p file -o windows -s

# Include PHP wrappers (php://, file://, data://)
python3 web/lfi_tester.py http://10.10.10.5/page.php -p file --wrappers

# Testing a specific file using session cookies
python3 web/lfi_tester.py http://10.10.10.5 -p file -f /etc/shadow -c 'PHPSESSID=abc123'

# POST method con headers custom
python3 web/lfi_tester.py http://10.10.10.5 -p file -m post -H 'X-Forwarded-For: 127.0.0.1'
```

Cubre: 15+ encodings de path traversal (`../`, `%2e%2e%2f`, double URL, UTF-8 overlong...), 26 archivos Linux + 11 Windows, PHP wrappers y detección automática de hits por contenido.

---

### `recon/subdomain_enum.py` — Subdomain Enumerator

Three modes: pure DNS brute-force (without external tools), ffuf vhost, and passive amass.

```bash
# DNS brute-force
python3 recon/subdomain_enum.py example.htb

# wordlist medium
python3 recon/subdomain_enum.py example.htb -w medium -s

# ffuf vhost mode
python3 recon/subdomain_enum.py example.htb -m ffuf --ip 10.10.10.5 --port 80

# amass passive
python3 recon/subdomain_enum.py example.htb -m amass -s

# show wordlists available
python3 recon/subdomain_enum.py --list-wordlists
```

| Mode    | Requires        | Use                         |
| ------- | --------------- | --------------------------- |
| `dns`   | solo Python     | HTB/THM                     |
| `ffuf`  | ffuf installed  | Vhost fuzzing               |
| `amass` | amass installed | Real domains, passive OSINT |
