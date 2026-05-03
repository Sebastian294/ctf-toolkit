#!/usr/bin/env python3
"""
dir_fuzz.py - Gobuster / ffuf wrapper for CTF web enumeration
Author: Sebastian294
"""

import argparse
import os
import shutil
import subprocess
import sys
from datetime import datetime

BANNER = r"""
=============================================
    Dir Fuzzer Module — by Sebastian294
=============================================
"""

WORDLISTS = {
    "common": "/usr/share/wordlists/dirb/common.txt",
    "medium": "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
    "big": "/usr/share/wordlists/dirbuster/directory-list-2.3-big.txt",
    "small": "/usr/share/wordlists/dirb/small.txt",
    "api": "/usr/share/wordlists/dirb/others/extensions_common.txt",
    "raft-med": "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
}

DEFAULT_EXTENSIONS = "php,html,txt,bak,zip,json,xml,js"


def check_tool(tool: str):
    if not shutil.which(tool):
        print(f"[-] '{tool}' not found. Install: sudo apt install {tool}")
        sys.exit(1)


def resolve_wordlist(wl: str) -> str:
    if os.path.isfile(wl):
        return wl
    if wl in WORDLISTS:
        path = WORDLISTS[wl]
        if os.path.isfile(path):
            return path
        print(f"[-] Wordlist preset '{wl}' points to {path} — file not found.")
        print("    Try installing: sudo apt install wordlists seclists")
        sys.exit(1)
    print(f"[-] Wordlist not found: {wl}")
    sys.exit(1)


def build_output_path(url: str, tool: str) -> str:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe = url.replace("://", "_").replace("/", "_").replace(":", "_")
    os.makedirs("output", exist_ok=True)
    return os.path.join("output", f"{safe}_{tool}_{ts}.txt")


def run_gobuster(
    url: str,
    wordlist: str,
    extensions: str,
    threads: int,
    status_codes: str,
    save: bool,
    extra: list,
):
    check_tool("gobuster")
    wl = resolve_wordlist(wordlist)
    out_path = build_output_path(url, "gobuster") if save else None

    cmd = [
        "gobuster",
        "dir",
        "-u",
        url,
        "-w",
        wl,
        "-x",
        extensions,
        "-t",
        str(threads),
        "-b",
        "404",
        "-s",
        status_codes,
        "--no-error",
    ]
    if out_path:
        cmd += ["-o", out_path]
    if extra:
        cmd.extend(extra)

    print(BANNER)
    print("[*] Tool     : gobuster")
    print(f"[*] Target   : {url}")
    print(f"[*] Wordlist : {wl}")
    print(f"[*] Ext      : {extensions}")
    print(f"[*] Threads  : {threads}")
    print(f"[*] Command  : {' '.join(cmd)}")
    print("-" * 60)

    try:
        subprocess.run(cmd, check=True)
    except subprocess.CalledProcessError as e:
        print(f"\n[-] gobuster error: {e}")
    except KeyboardInterrupt:
        print("\n[!] Interrupted.")

    if out_path:
        print(f"\n[+] Output saved: {out_path}")


def run_ffuf(
    url: str,
    wordlist: str,
    extensions: str,
    threads: int,
    status_codes: str,
    save: bool,
    extra: list,
):
    check_tool("ffuf")
    wl = resolve_wordlist(wordlist)

    # ffuf needs FUZZ keyword in URL
    if "FUZZ" not in url:
        url = url.rstrip("/") + "/FUZZ"

    out_path = build_output_path(url, "ffuf") if save else None

    cmd = [
        "ffuf",
        "-u",
        url,
        "-w",
        wl,
        "-e",
        extensions,
        "-t",
        str(threads),
        "-mc",
        status_codes,
        "-ic",  # ignore wordlist comments
        "-c",  # colorized output
    ]
    if out_path:
        cmd += ["-o", out_path, "-of", "json"]
    if extra:
        cmd.extend(extra)

    print(BANNER)
    print("[*] Tool     : ffuf")
    print(f"[*] Target   : {url}")
    print(f"[*] Wordlist : {wl}")
    print(f"[*] Ext      : {extensions}")
    print(f"[*] Threads  : {threads}")
    print(f"[*] Command  : {' '.join(cmd)}")
    print("-" * 60)

    try:
        subprocess.run(cmd, check=True)
    except subprocess.CalledProcessError as e:
        print(f"\n[-] ffuf error: {e}")
    except KeyboardInterrupt:
        print("\n[!] Interrupted.")

    if out_path:
        print(f"\n[+] Output saved: {out_path}")


def list_wordlists():
    print("\nBuilt-in wordlist presets:\n")
    for name, path in WORDLISTS.items():
        exists = "✓" if os.path.isfile(path) else "✗ (not installed)"
        print(f"  {name:<12} {exists}  →  {path}")
    print("\nYou can also pass a custom path with -w /path/to/wordlist.txt\n")


def main():
    parser = argparse.ArgumentParser(
        description="CTF Toolkit — Dir Fuzzer (gobuster / ffuf)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
        "  python3 dir_fuzz.py http://10.10.10.5\n"
        "  python3 dir_fuzz.py http://10.10.10.5 -t ffuf -w medium -s\n"
        "  python3 dir_fuzz.py http://10.10.10.5 -x php,txt -c 200,301\n"
        "  python3 dir_fuzz.py --list-wordlists",
    )

    parser.add_argument("url", nargs="?", help="Target URL (e.g. http://10.10.10.5)")
    parser.add_argument(
        "-t",
        "--tool",
        choices=["gobuster", "ffuf"],
        default="gobuster",
        help="Tool to use (default: gobuster)",
    )
    parser.add_argument(
        "-w",
        "--wordlist",
        default="common",
        help="Wordlist preset or path (default: common)",
    )
    parser.add_argument(
        "-x",
        "--extensions",
        default=DEFAULT_EXTENSIONS,
        help=f"Extensions to fuzz (default: {DEFAULT_EXTENSIONS})",
    )
    parser.add_argument(
        "--threads", type=int, default=40, help="Number of threads (default: 40)"
    )
    parser.add_argument(
        "-c",
        "--codes",
        default="200,204,301,302,307,401,403",
        help="Status codes to show",
    )
    parser.add_argument(
        "-s", "--save", action="store_true", help="Save output to ./output/"
    )
    parser.add_argument(
        "-e",
        "--extra",
        nargs=argparse.REMAINDER,
        help="Extra flags passed directly to the tool",
    )
    parser.add_argument(
        "--list-wordlists",
        action="store_true",
        help="Show available wordlist presets and exit",
    )

    args = parser.parse_args()

    if args.list_wordlists:
        list_wordlists()
        sys.exit(0)

    if not args.url:
        parser.print_help()
        sys.exit(1)

    if args.tool == "gobuster":
        run_gobuster(
            args.url,
            args.wordlist,
            args.extensions,
            args.threads,
            args.codes,
            args.save,
            args.extra or [],
        )
    else:
        run_ffuf(
            args.url,
            args.wordlist,
            args.extensions,
            args.threads,
            args.codes,
            args.save,
            args.extra or [],
        )


if __name__ == "__main__":
    main()
