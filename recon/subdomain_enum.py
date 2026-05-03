#!/usr/bin/env python3
"""
subdomain_enum.py - Subdomain enumeration via DNS brute-force + ffuf/amass
Author: Sebastian294
"""

import argparse
import os
import shutil
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

BANNER = r"""
=================================================
    Subdomain Enumerator — by Sebastian294
=================================================
"""

WORDLISTS = {
    "small": "/usr/share/wordlists/dirb/small.txt",
    "common": "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
    "medium": "/usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt",
    "big": "/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt",
    "combined": "/usr/share/seclists/Discovery/DNS/combined_subdomains.txt",
}

DNS_SERVERS = ["8.8.8.8", "1.1.1.1", "9.9.9.9"]


# ─── DNS Brute-force (pure Python, no external tool needed) ───────────────────


def resolve(
    subdomain: str, domain: str, dns_server: str | None = None
) -> tuple[str, list[str]]:
    fqdn = f"{subdomain}.{domain}"
    try:
        result = socket.getaddrinfo(fqdn, None)
        ips = list({str(r[4][0]) for r in result})
        return fqdn, ips
    except (socket.gaierror, OSError):
        return fqdn, []


def load_wordlist(wl: str) -> list:
    if os.path.isfile(wl):
        path = wl
    elif wl in WORDLISTS:
        path = WORDLISTS[wl]
        if not os.path.isfile(path):
            print(f"[-] Preset '{wl}' → {path} not found.")
            print("    Install: sudo apt install seclists")
            sys.exit(1)
    else:
        print(f"[-] Wordlist not found: {wl}")
        sys.exit(1)

    with open(path, "r", errors="ignore") as f:
        words = [
            line.strip() for line in f if line.strip() and not line.startswith("#")
        ]
    return words


def brute_dns(
    domain: str, wordlist: str, threads: int, save: bool, verbose: bool
) -> list:
    print("\n[*] Mode     : DNS brute-force (pure Python)")
    print(f"[*] Domain   : {domain}")

    words = load_wordlist(wordlist)
    print(f"[*] Wordlist : {wordlist} ({len(words)} entries)")
    print(f"[*] Threads  : {threads}")
    print("-" * 60)

    found = []
    tested = 0

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(resolve, w, domain): w for w in words}
        for future in as_completed(futures):
            tested += 1
            fqdn, ips = future.result()
            if verbose and tested % 200 == 0:
                print(f"  [{tested}/{len(words)}] scanning...")
            if ips:
                ip_str = ", ".join(ips)
                print(f"[+] {fqdn:<45} → {ip_str}")
                found.append({"fqdn": fqdn, "ips": ips})

    return found


# ─── ffuf vhost/subdomain mode ────────────────────────────────────────────────


def run_ffuf(
    domain: str, wordlist: str, ip: str, port: int, threads: int, save: bool
) -> list:
    if not shutil.which("ffuf"):
        print("[-] ffuf not found: sudo apt install ffuf")
        sys.exit(1)

    wl = wordlist if os.path.isfile(wordlist) else WORDLISTS.get(wordlist, wordlist)
    if not os.path.isfile(wl):
        print(f"[-] Wordlist not found: {wl}")
        sys.exit(1)

    scheme = "https" if port == 443 else "http"
    target_ip = ip if ip else domain
    url = f"{scheme}://{target_ip}:{port}/"

    out_path = None
    if save:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        os.makedirs("output", exist_ok=True)
        out_path = os.path.join("output", f"subdomain_ffuf_{domain}_{ts}.json")

    cmd = [
        "ffuf",
        "-u",
        url,
        "-w",
        f"{wl}:FUZZ",
        "-H",
        f"Host: FUZZ.{domain}",
        "-t",
        str(threads),
        "-mc",
        "200,204,301,302,307,401,403",
        "-ic",
        "-c",
        "-fs",
        "0",
    ]
    if out_path:
        cmd += ["-o", out_path, "-of", "json"]

    print("\n[*] Mode     : ffuf vhost enumeration")
    print(f"[*] Domain   : {domain}")
    print(f"[*] Target   : {url}")
    print(f"[*] Header   : Host: FUZZ.{domain}")
    print(f"[*] Command  : {' '.join(cmd)}")
    print("-" * 60)

    try:
        subprocess.run(cmd, check=True)
    except subprocess.CalledProcessError as e:
        print(f"[-] ffuf error: {e}")
    except KeyboardInterrupt:
        print("\n[!] Interrupted.")

    if out_path:
        print(f"\n[+] Results saved: {out_path}")
    return []


# ─── amass passive ────────────────────────────────────────────────────────────


def run_amass(domain: str, save: bool) -> list:
    if not shutil.which("amass"):
        print("[-] amass not found: sudo apt install amass")
        sys.exit(1)

    out_path = None
    if save:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        os.makedirs("output", exist_ok=True)
        out_path = os.path.join("output", f"subdomain_amass_{domain}_{ts}.txt")

    cmd = ["amass", "enum", "-passive", "-d", domain]
    if out_path:
        cmd += ["-o", out_path]

    print("\n[*] Mode    : amass passive enumeration")
    print(f"[*] Domain  : {domain}")
    print(f"[*] Command : {' '.join(cmd)}")
    print("-" * 60)

    try:
        subprocess.run(cmd, check=True)
    except subprocess.CalledProcessError as e:
        print(f"[-] amass error: {e}")
    except KeyboardInterrupt:
        print("\n[!] Interrupted.")

    if out_path:
        print(f"\n[+] Results saved: {out_path}")
    return []


# ─── Save results ─────────────────────────────────────────────────────────────


def save_results(found: list, domain: str):
    if not found:
        return
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    os.makedirs("output", exist_ok=True)
    out_path = os.path.join("output", f"subdomain_dns_{domain}_{ts}.txt")
    with open(out_path, "w") as f:
        for entry in found:
            ips = ", ".join(entry["ips"])
            f.write(f"{entry['fqdn']:<50} {ips}\n")
    print(f"\n[+] Results saved: {out_path}")


def list_wordlists():
    print("\nBuilt-in wordlist presets:\n")
    for name, path in WORDLISTS.items():
        exists = "✓" if os.path.isfile(path) else "✗ (not installed)"
        print(f"  {name:<10} {exists}  →  {path}")
    print("\nInstall with: sudo apt install seclists\n")


def main():
    parser = argparse.ArgumentParser(
        description="CTF Toolkit — Subdomain Enumerator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
        "  python3 recon/subdomain_enum.py example.htb\n"
        "  python3 recon/subdomain_enum.py example.htb -w medium -s\n"
        "  python3 recon/subdomain_enum.py example.htb -m ffuf --ip 10.10.10.5\n"
        "  python3 recon/subdomain_enum.py example.htb -m amass -s\n"
        "  python3 recon/subdomain_enum.py --list-wordlists",
    )

    parser.add_argument("domain", nargs="?", help="Target domain (e.g. example.htb)")
    parser.add_argument(
        "-m",
        "--mode",
        choices=["dns", "ffuf", "amass"],
        default="dns",
        help="Enumeration mode (default: dns brute-force)",
    )
    parser.add_argument(
        "-w",
        "--wordlist",
        default="common",
        help="Wordlist preset or path (default: common)",
    )
    parser.add_argument(
        "--ip",
        default=None,
        help="Target IP (required for ffuf vhost mode against HTB boxes)",
    )
    parser.add_argument(
        "--port", type=int, default=80, help="Port for ffuf mode (default: 80)"
    )
    parser.add_argument(
        "-t",
        "--threads",
        type=int,
        default=50,
        help="Threads for dns/ffuf mode (default: 50)",
    )
    parser.add_argument(
        "-s", "--save", action="store_true", help="Save output to ./output/"
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show progress counter during DNS scan",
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

    if not args.domain:
        parser.print_help()
        sys.exit(1)

    print(BANNER)

    if args.mode == "dns":
        found = brute_dns(
            args.domain, args.wordlist, args.threads, args.save, args.verbose
        )
        print(f"\n[*] Scan complete — {len(found)} subdomains found")
        if args.save and found:
            save_results(found, args.domain)

    elif args.mode == "ffuf":
        if not args.ip:
            print(
                "[!] Tip: for HTB boxes use --ip <machine-ip> so ffuf hits the right server."
            )
        run_ffuf(
            args.domain, args.wordlist, args.ip, args.port, args.threads, args.save
        )

    elif args.mode == "amass":
        run_amass(args.domain, args.save)


if __name__ == "__main__":
    main()
