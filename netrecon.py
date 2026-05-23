#!/usr/bin/env python3
"""
NetRecon - Network Reconnaissance Tool
For authorized security testing only.
"""

import argparse
import sys
import socket
import struct
import threading
import time
import json
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

try:
    from colorama import Fore, Style, init
    init(autoreset=True)
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False

    class Fore:
        RED = GREEN = YELLOW = CYAN = WHITE = RESET = ""
    class Style:
        RESET_ALL = ""


VERSION = "1.0.0"
BANNER = f"""
{Fore.CYAN}╔══════════════════════════════════════╗
║        NetRecon v{VERSION}              ║
║   Network Reconnaissance Tool        ║
╚══════════════════════════════════════╝{Style.RESET_ALL}
"""

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Proxy",
    8443: "HTTPS-Alt", 9200: "Elasticsearch", 27017: "MongoDB",
}


class Scanner:
    def __init__(self, timeout=1, threads=100):
        self.timeout = timeout
        self.threads = threads
        self.results = {}

    def tcp_scan(self, host, port):
        """TCP connect scan on a single port."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            return port, result == 0
        except (socket.error, OSError):
            return port, False

    def grab_banner(self, host, port):
        """Attempt to grab service banner."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            sock.connect((host, port))
            sock.send(b"HEAD / HTTP/1.1\r\nHost: " + host.encode() + b"\r\n\r\n")
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            return banner[:200]
        except:
            return ""

    def scan_ports(self, host, ports, grab_banners=False):
        """Scan multiple ports on a host."""
        open_ports = []
        print(f"\n{Fore.CYAN}[*] Scanning {host}...{Style.RESET_ALL}")

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self.tcp_scan, host, port): port for port in ports}
            for future in as_completed(futures):
                port, is_open = future.result()
                if is_open:
                    service = COMMON_PORTS.get(port, "unknown")
                    banner = ""
                    if grab_banners:
                        banner = self.grab_banner(host, port)
                    open_ports.append({
                        "port": port,
                        "service": service,
                        "banner": banner
                    })
                    status = f"{Fore.GREEN}OPEN{Style.RESET_ALL}"
                    svc_info = f" ({service})" if service != "unknown" else ""
                    print(f"  {status} {port}/tcp{svc_info}")

        open_ports.sort(key=lambda x: x["port"])
        self.results[host] = open_ports
        return open_ports

    def discover_hosts(self, subnet):
        """Discover live hosts via TCP ping on common ports."""
        live_hosts = []
        base_ip = ".".join(subnet.split(".")[:3])
        print(f"\n{Fore.CYAN}[*] Discovering hosts on {subnet}...{Style.RESET_ALL}")

        def ping_host(ip):
            for port in [80, 443, 22, 445]:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(0.5)
                    result = sock.connect_ex((ip, port))
                    sock.close()
                    if result == 0:
                        return ip
                except:
                    pass
            return None

        with ThreadPoolExecutor(max_workers=200) as executor:
            futures = {
                executor.submit(ping_host, f"{base_ip}.{i}"): f"{base_ip}.{i}"
                for i in range(1, 255)
            }
            for future in as_completed(futures):
                result = future.result()
                if result:
                    live_hosts.append(result)
                    print(f"  {Fore.GREEN}[+] Host alive: {result}{Style.RESET_ALL}")

        live_hosts.sort(key=lambda ip: int(ip.split(".")[-1]))
        return live_hosts

    def resolve_hostname(self, host):
        """Resolve hostname to IP."""
        try:
            return socket.gethostbyname(host)
        except socket.gaierror:
            return host

    def export_json(self, filename):
        """Export results to JSON."""
        with open(filename, 'w') as f:
            json.dump({
                "scan_time": datetime.now().isoformat(),
                "results": self.results
            }, f, indent=2)
        print(f"\n{Fore.GREEN}[+] Results exported to {filename}{Style.RESET_ALL}")

    def export_csv(self, filename):
        """Export results to CSV."""
        with open(filename, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(["Host", "Port", "Service", "Banner"])
            for host, ports in self.results.items():
                for p in ports:
                    writer.writerow([host, p["port"], p["service"], p["banner"]])
        print(f"\n{Fore.GREEN}[+] Results exported to {filename}{Style.RESET_ALL}")


def parse_ports(port_str):
    """Parse port specification string."""
    ports = []
    if port_str == "all":
        return list(range(1, 65536))
    for part in port_str.split(","):
        if "-" in part:
            start, end = part.split("-")
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))


def cmd_discover(args):
    scanner = Scanner(timeout=args.timeout)
    hosts = scanner.discover_hosts(args.target)
    print(f"\n{Fore.CYAN}[*] Found {len(hosts)} live hosts{Style.RESET_ALL}")
    if args.output == "json":
        scanner.results = {"live_hosts": hosts}
        scanner.export_json(args.file or "hosts.json")


def cmd_scan(args):
    scanner = Scanner(timeout=args.timeout, threads=args.threads)
    targets = [t.strip() for t in args.target.split(",")]
    ports = parse_ports(args.ports)

    for target in targets:
        ip = scanner.resolve_hostname(target)
        scanner.scan_ports(ip, ports, grab_banners=args.services)

    # Print summary
    print(f"\n{Fore.CYAN}{'='*50}")
    print(f" SCAN SUMMARY")
    print(f"{'='*50}{Style.RESET_ALL}")
    for host, open_ports in scanner.results.items():
        print(f"\n  {Fore.WHITE}{host}:{Style.RESET_ALL}")
        if not open_ports:
            print(f"    No open ports found")
        for p in open_ports:
            print(f"    {p['port']}/tcp  {p['service']}")
            if p['banner']:
                print(f"      Banner: {p['banner'][:80]}")

    if args.output == "json":
        scanner.export_json(args.file or "scan_results.json")
    elif args.output == "csv":
        scanner.export_csv(args.file or "scan_results.csv")


def cmd_full(args):
    scanner = Scanner(timeout=args.timeout, threads=args.threads)
    hosts = scanner.discover_hosts(args.target)
    ports = parse_ports(args.ports)

    print(f"\n{Fore.CYAN}[*] Scanning {len(hosts)} discovered hosts...{Style.RESET_ALL}")
    for host in hosts:
        scanner.scan_ports(host, ports, grab_banners=True)

    if args.output == "json":
        scanner.export_json(args.file or "full_scan.json")
    elif args.output == "csv":
        scanner.export_csv(args.file or "full_scan.csv")


def main():
    print(BANNER)
    parser = argparse.ArgumentParser(
        description="NetRecon - Network Reconnaissance Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s discover 192.168.1.0/24
  %(prog)s scan 192.168.1.1 --ports 1-1024
  %(prog)s scan 192.168.1.1 --services --output json --file results.json
  %(prog)s full 192.168.1.0/24 --ports 1-1000
        """
    )
    parser.add_argument("--version", action="version", version=f"NetRecon {VERSION}")

    subparsers = parser.add_subparsers(dest="command", help="Command to execute")

    # discover command
    disc = subparsers.add_parser("discover", help="Discover live hosts on network")
    disc.add_argument("target", help="Target subnet (e.g., 192.168.1.0/24)")
    disc.add_argument("--timeout", type=float, default=1, help="Connection timeout")
    disc.add_argument("--output", choices=["json"], help="Export format")
    disc.add_argument("--file", help="Output filename")

    # scan command
    scan = subparsers.add_parser("scan", help="Scan ports on target(s)")
    scan.add_argument("target", help="Target host(s), comma-separated")
    scan.add_argument("--ports", default="1-1024", help="Port range (e.g., 1-1024, 22,80,443, or 'all')")
    scan.add_argument("--services", action="store_true", help="Grab service banners")
    scan.add_argument("--timeout", type=float, default=1, help="Connection timeout")
    scan.add_argument("--threads", type=int, default=100, help="Number of threads")
    scan.add_argument("--output", choices=["json", "csv"], help="Export format")
    scan.add_argument("--file", help="Output filename")

    # full command
    full = subparsers.add_parser("full", help="Full network reconnaissance")
    full.add_argument("target", help="Target subnet (e.g., 192.168.1.0/24)")
    full.add_argument("--ports", default="1-1024", help="Port range")
    full.add_argument("--timeout", type=float, default=1, help="Connection timeout")
    full.add_argument("--threads", type=int, default=100, help="Number of threads")
    full.add_argument("--output", choices=["json", "csv"], help="Export format")
    full.add_argument("--file", help="Output filename")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    commands = {
        "discover": cmd_discover,
        "scan": cmd_scan,
        "full": cmd_full,
    }
    commands[args.command](args)


if __name__ == "__main__":
    main()
