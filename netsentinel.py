#!/usr/bin/env python3
"""
NetSentinel - Network Security Scanner
A Python tool that scans networks, identifies services, and generates reports.

Author: [Your Name]
License: MIT
Version: 1.0.0
"""

import argparse
import logging
import socket
import json
import os
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Optional

try:
    import nmap
except ImportError:
    print("[-] python-nmap not installed. Run: pip install python-nmap")
    exit(1)

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.progress import Progress
except ImportError:
    print("[-] rich not installed. Run: pip install rich")
    exit(1)


# ─── Configuration ───
VERSION = "1.0.0"
AUTHOR = "[Your Name]"
console = Console()

# Common vulnerable ports to flag
VULN_PORTS = {
    21: "FTP - Often misconfigured, allows anonymous access",
    23: "Telnet - Unencrypted, credentials sent in cleartext",
    445: "SMB - Vulnerable to EternalBlue (MS17-010)",
    3389: "RDP - Often exposed, brute-force target",
    8080: "HTTP Alt - Often unpatched web apps",
}

# Common ports to scan if no range specified
DEFAULT_PORTS = "21,22,23,25,53,80,110,143,443,445,993,995,1723,3306,3389,5432,8080,8443"


class NetSentinel:
    """Main scanner class - handles all scanning operations."""

    def __init__(self, target: str, ports: str = DEFAULT_PORTS, threads: int = 10):
        self.target = target
        self.ports = ports
        self.threads = threads
        self.results: List[Dict] = []
        self.vuln_count = 0
        self.scan_time = ""
        self.logger = self._setup_logging()

    def _setup_logging(self) -> logging.Logger:
        """Configure logging to file."""
        os.makedirs("logs", exist_ok=True)
        log_file = f"logs/scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        logger = logging.getLogger("NetSentinel")
        logger.setLevel(logging.INFO)
        handler = logging.FileHandler(log_file)
        handler.setFormatter(logging.Formatter(
            '%(asctime)s - %(levelname)s - %(message)s'
        ))
        logger.addHandler(handler)
        return logger

    def scan_target(self) -> List[Dict]:
        """Scan the target and return results."""
        self.logger.info(f"Starting scan on {self.target} ports {self.ports}")
        console.print(Panel(
            f"[cyan]Target:[/cyan] {self.target}\n"
            f"[cyan]Ports:[/cyan] {self.ports}\n"
            f"[cyan]Threads:[/cyan] {self.threads}",
            title="🛡️ NetSentinel v" + VERSION,
            border_style="blue"
        ))

        scanner = nmap.PortScanner()
        start_time = datetime.now()

        try:
            scanner.scan(self.target, self.ports, arguments="-sV -T4")
        except nmap.PortScannerError as e:
            console.print(f"[red][-] Nmap error: {e}[/red]")
            self.logger.error(f"Nmap error: {e}")
            return []
        except Exception as e:
            console.print(f"[red][-] Unexpected error: {e}[/red]")
            self.logger.error(f"Unexpected error: {e}")
            return []

        self.scan_time = str(datetime.now() - start_time)

        # Parse results
        for host in scanner.all_hosts():
            for proto in scanner[host].all_protocols():
                for port in scanner[host][proto].keys():
                    service = scanner[host][proto][port]
                    result = {
                        "host": host,
                        "hostname": scanner[host].hostname(),
                        "port": port,
                        "protocol": proto,
                        "state": service["state"],
                        "service": service.get("name", "unknown"),
                        "product": service.get("product", ""),
                        "version": service.get("version", ""),
                        "vulnerable": port in VULN_PORTS,
                        "vuln_note": VULN_PORTS.get(port, "")
                    }
                    self.results.append(result)
                    if result["vulnerable"]:
                        self.vuln_count += 1

        self.logger.info(f"Scan complete. {len(self.results)} ports found, {self.vuln_count} flagged.")
        return self.results

    def display_results(self):
        """Display results in a rich table."""
        if not self.results:
            console.print("[yellow][!] No open ports found.[/yellow]")
            return

        table = Table(title="🔍 Scan Results", border_style="blue")
        table.add_column("Host", style="cyan")
        table.add_column("Port", style="yellow")
        table.add_column("Service", style="green")
        table.add_column("Version", style="white")
        table.add_column("Status", style="bold")
        table.add_column("⚠️ Flag", style="red")

        for r in self.results:
            status = "[green]OPEN[/green]" if r["state"] == "open" else "[red]CLOSED[/red]"
            flag = f"[red]{r['vuln_note']}[/red]" if r["vulnerable"] else ""
            version = f"{r['product']} {r['version']}".strip()
            table.add_row(r["host"], str(r["port"]), r["service"],
                          version, status, flag)

        console.print(table)
        console.print(f"\n[cyan]Scan time:[/cyan] {self.scan_time}")
        console.print(f"[green]Open ports:[/green] {len([r for r in self.results if r['state'] == 'open'])}")
        console.print(f"[red]Flagged:[/red] {self.vuln_count}")

    def generate_html_report(self, filename: str):
        """Generate an HTML report of findings."""
        os.makedirs("reports", exist_ok=True)
        filepath = os.path.join("reports", filename)

        # Build HTML without f-string to avoid CSS brace conflicts
        html = "<!DOCTYPE html>\n"
        html += "<html>\n<head><title>NetSentinel Report - " + self.target + "</title>\n"
        html += "<style>\n"
        html += "body { font-family: Segoe UI; background: #0a0e1a; color: #fff; padding: 30px; }\n"
        html += "h1 { color: #38bdf8; } h2 { color: #f59e0b; }\n"
        html += "table { border-collapse: collapse; width: 100%; margin: 20px 0; }\n"
        html += "th, td { border: 1px solid #334155; padding: 10px; text-align: left; }\n"
        html += "th { background: #1e293b; color: #38bdf8; }\n"
        html += ".flag { background: rgba(239,68,68,0.2); color: #ef4444; }\n"
        html += ".summary { background: #1e293b; padding: 20px; border-radius: 10px; margin: 20px 0; }\n"
        html += "</style></head>\n<body>\n"
        html += "<h1>NetSentinel Scan Report</h1>\n"
        html += "<div class='summary'>\n"
        html += "<p><strong>Target:</strong> " + self.target + "</p>\n"
        html += "<p><strong>Date:</strong> " + datetime.now().strftime('%Y-%m-%d %H:%M:%S') + "</p>\n"
        html += "<p><strong>Scan Duration:</strong> " + self.scan_time + "</p>\n"
        html += "<p><strong>Open Ports:</strong> " + str(len([r for r in self.results if r['state'] == 'open'])) + "</p>\n"
        html += "<p><strong>Flagged Ports:</strong> " + str(self.vuln_count) + "</p>\n"
        html += "</div>\n"
        html += "<h2>Findings</h2>\n"
        html += "<table>\n"
        html += "<tr><th>Host</th><th>Port</th><th>Service</th><th>Version</th><th>Status</th><th>Security Note</th></tr>\n"

        for r in self.results:
            vuln_class = " class='flag'" if r["vulnerable"] else ""
            version = (r['product'] + " " + r['version']).strip()
            html += "<tr" + vuln_class + ">"
            html += "<td>" + str(r['host']) + "</td>"
            html += "<td>" + str(r['port']) + "</td>"
            html += "<td>" + str(r['service']) + "</td>"
            html += "<td>" + version + "</td>"
            html += "<td>" + r['state'].upper() + "</td>"
            html += "<td>" + str(r['vuln_note']) + "</td>"
            html += "</tr>\n"

        html += "</table>\n"
        html += "<p style='color:#94a3b8;'>Generated by NetSentinel v" + VERSION + "</p>\n"
        html += "</body></html>"

        with open(filepath, "w") as f:
            f.write(html)

        console.print(f"[green][+] Report saved:[/green] {filepath}")
        self.logger.info(f"Report saved to {filepath}")
