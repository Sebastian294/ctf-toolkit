#!/usr/bin/env python3
"""
nmap_scan.py - Nmap wrapper for CTF reconnaissance
Author: Sebastian294
"""

import argparse
import os
import subprocess
import sys
from datetime import datetime

BANNER = r"""
=============================================
    Nmap Recon Module — by Sebastian294
=============================================
"""

SCAN_PROFILES = {
    "quick": {
        "desc": "Fast scan — top 1000 ports",
        "flags": ["-T4", "--open", "-sV", "--min-rate=1000"],
    },
    "full": {
        "desc": "Full port scan — all 65535 ports",
        "flags": ["-T4", "-p-", "--open", "-sV", "--min-rate=5000"],
    },
    "stealth": {
        "desc": "Stealth SYN scan (requires root)",
        "flags": ["-sS", "-T2", "-p-", "--open"],
    },
    "vuln": {
        "desc": "Vulnerability scripts scan",
        "flags": ["-T4", "-sV", "-sC", "--script=vuln"],
    },
    "udp": {
        "desc": "UDP top 200 ports",
        "flags": ["-sU", "--top-ports=200", "-T4"],
    },
    "os": {
        "desc": "OS detection + traceroute (requires root)",
        "flags": ["-T4", "-A", "-p-", "--open"],
    },
}


def check_nmap():
    result = subprocess.run(["which", "nmap"], capture_output=True, text=True)
    if result.returncode != 0:
        print("[-] nmap not found. Install it: sudo apt install nmap")
        sys.exit(1)


def build_output_path(target: str, profile: str) -> str:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = target.replace(".", "_").replace("/", "_")
    filename = f"{safe_target}_{profile}_{ts}"
    os.makedirs("output", exist_ok=True)
    return os.path.join("output", filename)


def run_scan(
    target: str, profile: str, extra_flags: list, save: bool, ports: str = None
):
    check_nmap()

    if profile not in SCAN_PROFILES:
        print(f"[-] Unknown profile '{profile}'. Choose: {', '.join(SCAN_PROFILES)}")
        sys.exit(1)

    flags = SCAN_PROFILES[profile]["flags"].copy()
    if extra_flags:
        flags.extend(extra_flags)
    if ports:
        flags += ["-p", ports]

    cmd = ["nmap"] + flags + [target]

    if save:
        out_path = build_output_path(target, profile)
        cmd += ["-oN", out_path + ".txt", "-oX", out_path + ".xml"]

    print(BANNER)
    print(f"[*] Target  : {target}")
    print(f"[*] Profile : {profile} — {SCAN_PROFILES[profile]['desc']}")
    print(f"[*] Command : {' '.join(cmd)}")
    print(f"[*] Started : {datetime.now().strftime('%H:%M:%S')}")
    print("-" * 60)

    try:
        subprocess.run(cmd, check=True)
    except subprocess.CalledProcessError as e:
        print(f"\n[-] Scan failed: {e}")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user.")
        sys.exit(0)

    if save:
        print(f"\n[+] Results saved to: {out_path}.txt / .xml")


def list_profiles():
    print("\nAvailable scan profiles:\n")
    for name, data in SCAN_PROFILES.items():
        print(f"  {name:<10} — {data['desc']}")
        print(f"             flags: {' '.join(data['flags'])}\n")


def main():
    parser = argparse.ArgumentParser(
        description="CTF Toolkit — Nmap Recon Module",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
        "  python3 nmap_scan.py 10.10.10.5\n"
        "  python3 nmap_scan.py 10.10.10.5 -p full -s\n"
        "  python3 nmap_scan.py 10.10.10.5 -p vuln --ports 80,443\n"
        "  python3 nmap_scan.py --list-profiles",
    )

    parser.add_argument("target", nargs="?", help="Target IP or hostname")
    parser.add_argument(
        "-p", "--profile", default="quick", help="Scan profile (default: quick)"
    )
    parser.add_argument(
        "-s", "--save", action="store_true", help="Save output to ./output/ folder"
    )
    parser.add_argument(
        "--ports", default=None, help="Custom ports (e.g. 80,443 or 1-1024)"
    )
    parser.add_argument(
        "-e",
        "--extra",
        nargs=argparse.REMAINDER,
        help="Extra nmap flags appended at the end",
    )
    parser.add_argument(
        "--list-profiles", action="store_true", help="List all scan profiles and exit"
    )

    args = parser.parse_args()

    if args.list_profiles:
        list_profiles()
        sys.exit(0)

    if not args.target:
        parser.print_help()
        sys.exit(1)

    run_scan(
        target=args.target,
        profile=args.profile,
        extra_flags=args.extra or [],
        save=args.save,
        ports=args.ports,
    )


if __name__ == "__main__":
    main()
