#!/usr/bin/env python3
"""
hash_id.py - Hash identifier + hashcat/john auto-crack launcher
Author: Sebastian294
"""

import argparse
import os
import re
import shutil
import subprocess
import sys

BANNER = r"""
==============================================
        Hash Identifier — by Sebastian294
==============================================
"""

# (regex, hash_name, hashcat_mode, john_format)
HASH_SIGNATURES = [
    (r"^[a-f0-9]{32}$", "MD5", "0", "md5"),
    (r"^[a-f0-9]{40}$", "SHA-1", "100", "raw-sha1"),
    (r"^[a-f0-9]{56}$", "SHA-224", "1300", None),
    (r"^[a-f0-9]{64}$", "SHA-256", "1400", "raw-sha256"),
    (r"^[a-f0-9]{96}$", "SHA-384", "10800", None),
    (r"^[a-f0-9]{128}$", "SHA-512", "1700", "raw-sha512"),
    (r"^\$2[ayb]\$.{56}$", "bcrypt", "3200", "bcrypt"),
    (r"^\$1\$.{8}\$.{22}$", "MD5-Crypt", "500", "md5crypt"),
    (r"^\$5\$.{0,16}\$.{43}$", "SHA-256-Crypt", "7400", "sha256crypt"),
    (r"^\$6\$.{0,16}\$.{86}$", "SHA-512-Crypt", "1800", "sha512crypt"),
    (r"^[a-f0-9]{32}:[a-z0-9]{32}$", "MD5 + Salt", "20", None),
    (r"^\$apr1\$.{8}\$.{22}$", "Apache MD5", "1600", "md5crypt"),
    (r"^[a-zA-Z0-9+/]{24}={0,2}$", "Base64 (maybe)", None, None),
    (r"^\$P\$.{31}$", "WordPress (phpass)", "400", "phpass"),
    (r"^[a-f0-9]{16}$", "MySQL323 / Half-MD5", "3000", None),
    (r"^\*[A-F0-9]{40}$", "MySQL4.1/SHA-1", "300", "mysql-sha1"),
    (r"^[a-f0-9]{40}:[a-f0-9]{40}$", "SHA-1 + Salt", "110", None),
    (r"^sha1\$[a-z0-9]+\$[a-f0-9]{40}$", "Django SHA-1", "800", None),
    (r"^[a-z0-9]{13}$", "DES-Crypt", "1500", "descrypt"),
    (r"^\$y\$.{0,4}\$.{43}\$.{43}$", "yescrypt", "None", "yescrypt"),
    (r"^[a-f0-9]{48}$", "SHA-384 (short) / Haval", None, None),
    (r"^[a-z0-9+/]{43}=$", "SHA-256 (b64)", None, None),
    (r"^[A-Z0-9]{13}$", "LM Hash", "3000", "lm"),
    (r"^[a-f0-9]{32}:[0-9]+$", "NTLM + rid", "1000", None),
    (r"^[a-f0-9]{32}$", "NTLM", "1000", "nt"),
]


def identify(hash_str: str) -> list:
    matches = []
    h = hash_str.strip()
    for pattern, name, hc_mode, john_fmt in HASH_SIGNATURES:
        if re.match(pattern, h, re.IGNORECASE):
            matches.append((name, hc_mode, john_fmt))
    return matches


def print_identification(hash_str: str, matches: list):
    print(BANNER)
    print(f"[*] Hash     : {hash_str}")
    print(f"[*] Length   : {len(hash_str.strip())} chars")
    print("-" * 55)

    if not matches:
        print("[-] No match found. Hash may be custom, salted, or encoded.")
        return

    print("[+] Possible types:\n")
    for i, (name, hc_mode, john_fmt) in enumerate(matches, 1):
        hc = hc_mode if hc_mode and hc_mode != "None" else "N/A"
        jf = john_fmt if john_fmt else "N/A"
        print(f"  {i}. {name}")
        print(f"     hashcat mode : {hc}")
        print(f"     john format  : {jf}\n")


def crack_hashcat(hash_str: str, mode: str, wordlist: str, rules: str):
    if not shutil.which("hashcat"):
        print("[-] hashcat not found: sudo apt install hashcat")
        sys.exit(1)

    hash_file = "/tmp/ctf_hash.txt"
    with open(hash_file, "w") as f:
        f.write(hash_str.strip() + "\n")

    cmd = ["hashcat", "-m", mode, hash_file, wordlist, "--force", "-O"]
    if rules:
        cmd += ["-r", rules]

    print("\n[*] Running hashcat...")
    print(f"[*] Command : {' '.join(cmd)}\n")
    print("-" * 55)
    try:
        subprocess.run(cmd, check=True)
    except subprocess.CalledProcessError:
        print(
            "[-] hashcat exited with error (hash may already be cracked — check ~/.hashcat/hashcat.potfile)"
        )
    except KeyboardInterrupt:
        print("\n[!] Interrupted.")


def crack_john(hash_str: str, fmt: str, wordlist: str):
    if not shutil.which("john"):
        print("[-] john not found: sudo apt install john")
        sys.exit(1)

    hash_file = "/tmp/ctf_hash.txt"
    with open(hash_file, "w") as f:
        f.write(hash_str.strip() + "\n")

    cmd = ["john", hash_file, f"--wordlist={wordlist}"]
    if fmt:
        cmd.append(f"--format={fmt}")

    print("\n[*] Running john...")
    print(f"[*] Command : {' '.join(cmd)}\n")
    print("-" * 55)
    try:
        subprocess.run(cmd, check=True)
        # show result
        subprocess.run(["john", hash_file, "--show"], check=False)
    except subprocess.CalledProcessError:
        print("[-] john exited with error.")
    except KeyboardInterrupt:
        print("\n[!] Interrupted.")


def main():
    parser = argparse.ArgumentParser(
        description="CTF Toolkit — Hash Identifier & Cracker",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
        "  python3 hash_id.py 5f4dcc3b5aa765d61d8327deb882cf99\n"
        "  python3 hash_id.py <hash> --crack --wordlist /usr/share/wordlists/rockyou.txt\n"
        "  python3 hash_id.py <hash> --crack --tool john\n"
        "  python3 hash_id.py <hash> --crack --mode 1800 --wordlist rockyou.txt",
    )

    parser.add_argument("hash", help="Hash string to identify")
    parser.add_argument(
        "--crack", action="store_true", help="Attempt to crack after identification"
    )
    parser.add_argument(
        "--tool",
        choices=["hashcat", "john"],
        default="hashcat",
        help="Cracking tool (default: hashcat)",
    )
    parser.add_argument(
        "--wordlist",
        default="/usr/share/wordlists/rockyou.txt",
        help="Wordlist path (default: rockyou.txt)",
    )
    parser.add_argument(
        "--mode", default=None, help="Force hashcat mode (overrides auto-detection)"
    )
    parser.add_argument(
        "--rules",
        default=None,
        help="Hashcat rules file (e.g. /usr/share/hashcat/rules/best64.rule)",
    )

    args = parser.parse_args()
    matches = identify(args.hash)
    print_identification(args.hash, matches)

    if not args.crack:
        if matches:
            print("[*] Add --crack to attempt cracking.")
        return

    if not matches and not args.mode:
        print("[-] Cannot crack: hash type unknown. Use --mode to force hashcat mode.")
        sys.exit(1)

    if not os.path.isfile(args.wordlist):
        print(f"[-] Wordlist not found: {args.wordlist}")
        sys.exit(1)

    # Use first match or forced mode
    if args.mode:
        hc_mode = args.mode
        john_fmt = None
    else:
        _, hc_mode, john_fmt = matches[0]

    if args.tool == "hashcat":
        if not hc_mode or hc_mode == "None":
            print(
                "[-] No hashcat mode for this hash type. Try --tool john or --mode <int>"
            )
            sys.exit(1)
        crack_hashcat(args.hash, hc_mode, args.wordlist, args.rules)
    else:
        if not john_fmt or john_fmt == "None":
            print(
                "[-] No john format for this hash type. Try --tool hashcat or --format <fmt>"
            )
            sys.exit(1)
        crack_john(args.hash, john_fmt, args.wordlist)


if __name__ == "__main__":
    main()
