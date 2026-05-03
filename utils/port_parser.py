#!/usr/bin/env python3
"""
port_parser.py - Parse Nmap XML output and extract actionable info for CTFs
Author: Sebastian294
"""

import argparse
import os
import sys
import xml.etree.ElementTree as ET
from datetime import datetime

BANNER = r"""
===========================================
        Port Parser — by Sebastian294
===========================================
"""

# Common CTF services and hints
SERVICE_HINTS = {
    "21": "FTP  — try anonymous login: ftp <ip> | user: anonymous",
    "22": "SSH  — check version, try default creds or key-based auth",
    "23": "Telnet — likely cleartext creds, try default passwords",
    "25": "SMTP — enumerate users: VRFY / EXPN commands",
    "53": "DNS  — try zone transfer: dig axfr @<ip> <domain>",
    "80": "HTTP — run dir_fuzz.py, check source, headers, robots.txt",
    "110": "POP3 — check for email creds or sensitive messages",
    "111": "RPCbind — run: rpcinfo -p <ip>",
    "135": "MSRPC — Windows: check for MS17-010 / SMB chain",
    "139": "NetBIOS — SMB: enum4linux -a <ip>",
    "143": "IMAP — enumerate email folders",
    "389": "LDAP — ldapsearch -x -H ldap://<ip> -b 'dc=domain,dc=com'",
    "443": "HTTPS — same as 80, check SSL cert for domain names",
    "445": "SMB  — smbclient -L //<ip> | crackmapexec smb <ip>",
    "873": "Rsync — list modules: rsync rsync://<ip>/",
    "1433": "MSSQL — try: sqsh -S <ip> -U sa",
    "1521": "Oracle DB — try odat or sqlplus",
    "2049": "NFS  — showmount -e <ip> | mount -t nfs <ip>:/ /mnt/",
    "3306": "MySQL — mysql -h <ip> -u root | try empty password",
    "3389": "RDP  — xfreerdp /v:<ip> | check for BlueKeep",
    "5432": "PostgreSQL — psql -h <ip> -U postgres",
    "5985": "WinRM — evil-winrm -i <ip> -u <user> -p <pass>",
    "6379": "Redis — redis-cli -h <ip> | check for unauth access",
    "8080": "HTTP-alt — same as 80, often admin panels",
    "8443": "HTTPS-alt — check for management interfaces",
    "27017": "MongoDB — mongo <ip> | check for unauth access",
}


def parse_xml(xml_file: str) -> list:
    if not os.path.isfile(xml_file):
        print(f"[-] File not found: {xml_file}")
        sys.exit(1)

    try:
        tree = ET.parse(xml_file)
    except ET.ParseError as e:
        print(f"[-] Failed to parse XML: {e}")
        sys.exit(1)

    root = tree.getroot()
    results = []

    for host in root.findall("host"):
        state = host.find("status")
        if state is None or state.get("state") != "up":
            continue

        addr_elem = host.find("address[@addrtype='ipv4']")
        if addr_elem is None:
            addr_elem = host.find("address[@addrtype='ipv6']")
        ip = addr_elem.get("addr", "unknown") if addr_elem is not None else "unknown"

        hostname = "N/A"
        hostnames = host.find("hostnames")
        if hostnames is not None:
            hn = hostnames.find("hostname")
            if hn is not None:
                hostname = hn.get("name", "N/A")

        ports_data = []
        ports_elem = host.find("ports")
        if ports_elem:
            for port in ports_elem.findall("port"):
                state_elem = port.find("state")
                if state_elem is None or state_elem.get("state") != "open":
                    continue

                portid = port.get("portid")
                protocol = port.get("protocol", "tcp")
                service_elem = port.find("service")
                service = (
                    service_elem.get("name", "unknown")
                    if service_elem is not None
                    else "unknown"
                )
                product = (
                    service_elem.get("product", "") if service_elem is not None else ""
                )
                version = (
                    service_elem.get("version", "") if service_elem is not None else ""
                )
                extra = (
                    service_elem.get("extrainfo", "")
                    if service_elem is not None
                    else ""
                )

                full_version = " ".join(filter(None, [product, version, extra])).strip()
                hint = SERVICE_HINTS.get(portid, "")

                ports_data.append(
                    {
                        "port": portid,
                        "proto": protocol,
                        "service": service,
                        "version": full_version,
                        "hint": hint,
                    }
                )

        results.append({"ip": ip, "hostname": hostname, "ports": ports_data})

    return results


def print_results(results: list, show_hints: bool, save: bool):
    print(BANNER)
    output_lines = []

    for host in results:
        header = f"\n{'=' * 60}\n  Host: {host['ip']}  ({host['hostname']})\n{'=' * 60}"
        print(header)
        output_lines.append(header)

        if not host["ports"]:
            msg = "  No open ports found."
            print(msg)
            output_lines.append(msg)
            continue

        col = f"  {'PORT':<8} {'PROTO':<6} {'SERVICE':<12} {'VERSION'}"
        print(col)
        print("  " + "-" * 56)
        output_lines.append(col)
        output_lines.append("  " + "-" * 56)

        for p in host["ports"]:
            ver_display = (
                p["version"][:35] + "..." if len(p["version"]) > 38 else p["version"]
            )
            row = f"  {p['port']:<8} {p['proto']:<6} {p['service']:<12} {ver_display}"
            print(row)
            output_lines.append(row)

            if show_hints and p["hint"]:
                hint_line = f"    └─ 💡 {p['hint']}"
                print(hint_line)
                output_lines.append(hint_line)

        # Quick attack surface summary
        ports_list = ", ".join(p["port"] for p in host["ports"])
        summary = f"\n  [+] Open ports: {ports_list}"
        print(summary)
        output_lines.append(summary)

    if save:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        os.makedirs("output", exist_ok=True)
        out_path = os.path.join("output", f"parsed_{ts}.txt")
        with open(out_path, "w") as f:
            f.write("\n".join(output_lines))
        print(f"\n[+] Report saved: {out_path}")


def main():
    parser = argparse.ArgumentParser(
        description="CTF Toolkit — Nmap XML Parser",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
        "  python3 port_parser.py output/scan.xml\n"
        "  python3 port_parser.py output/scan.xml --hints\n"
        "  python3 port_parser.py output/scan.xml --hints -s",
    )
    parser.add_argument("xml_file", help="Nmap XML output file")
    parser.add_argument(
        "--hints", action="store_true", help="Show CTF attack hints per service"
    )
    parser.add_argument(
        "-s", "--save", action="store_true", help="Save parsed report to ./output/"
    )

    args = parser.parse_args()
    results = parse_xml(args.xml_file)

    if not results:
        print("[-] No live hosts found in XML.")
        sys.exit(0)

    print_results(results, args.hints, args.save)


if __name__ == "__main__":
    main()
