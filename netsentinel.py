#!/usr/bin/env python3
"""
NetSentinel - Automated Network Reconnaissance & Reporting Tool
================================================================
A Python-based network scanner that performs host discovery, port
scanning, service/OS detection, and generates a polished HTML report.

If nmap (https://nmap.org) is installed and on PATH, the tool uses it
for full -sV / -O detection. Otherwise, it falls back to a built-in
pure-Python TCP connect scanner (no external binary required).

Author : NetSentinel Project
License: MIT
"""

import os
import sys
import time
import json
import socket
import shutil
import argparse
import logging
import platform
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# python-nmap is OPTIONAL — we fall back to a socket scanner if it's missing.
HAVE_NMAP_LIB = True
try:
    import nmap
except ImportError:
    HAVE_NMAP_LIB = False

# rich is OPTIONAL — for pretty console output.
HAVE_RICH = True
try:
    from rich.console import Console
    from rich.panel import Panel
    console = Console()
except ImportError:
    HAVE_RICH = False
    console = None


# ----------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------
REPORT_DIR  = "reports"
LOG_DIR     = "logs"
LOG_FILE    = os.path.join(LOG_DIR, f"netsentinel_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log")
SOCKET_WORKERS = 200          # threads for fallback socket scan
SOCKET_TIMEOUT = 1.0         # seconds per connection attempt

# Common service names for the fallback scanner (no nmap service database).
WELL_KNOWN_SERVICES = {
    20:"ftp-data", 21:"ftp", 22:"ssh", 23:"telnet", 25:"smtp", 53:"dns",
    67:"dhcp-server", 68:"dhcp-client", 69:"tftp", 80:"http", 110:"pop3",
    111:"rpcbind", 119:"nntp", 123:"ntp", 135:"msrpc", 137:"netbios-ns",
    138:"netbios-dgm", 139:"netbios-ssn", 143:"imap", 161:"snmp", 162:"snmptrap",
    179:"bgp", 194:"irc", 389:"ldap", 443:"https", 445:"microsoft-ds",
    465:"smtps", 500:"isakmp", 512:"rexec", 513:"rlogin", 514:"syslog",
    515:"printer", 520:"rip", 587:"submission", 636:"ldaps", 631:"ipp",
    639:"pim-rp-disc", 646:"ldp", 691:"msexch-routing", 873:"rsync",
    990:"ftps", 993:"imaps", 995:"pop3s", 1080:"socks", 1194:"openvpn",
    1433:"mssql", 1434:"ms-sql-m", 1521:"oracle", 1723:"pptp", 1812:"radius",
    2049:"nfs", 2086:"cpanel", 2222:"ssh-alt", 3306:"mysql", 3389:"rdp",
    3478:"stun", 5060:"sip", 5432:"postgresql", 5666:"nrpe", 5672:"amqp",
    5900:"vnc", 5985:"winrm-http", 5986:"winrm-https", 6379:"redis",
    6443:"kubernetes-api", 6667:"irc", 8000:"http-alt", 8080:"http-proxy",
    8081:"http-alt", 8443:"https-alt", 8888:"http-alt", 9000:"http-alt",
    9090:"websm", 9091:"websm", 9200:"elasticsearch", 9300:"elasticsearch",
    9418:"git", 10000:"webmin", 11211:"memcached", 27017:"mongodb",
    27018:"mongodb", 27019:"mongodb", 50070:"hadoop-namenode",
}


def setup_logging():
    os.makedirs(LOG_DIR, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)-8s | %(message)s",
        handlers=[
            logging.FileHandler(LOG_FILE, encoding="utf-8"),
            logging.StreamHandler(),
        ],
    )
    return logging.getLogger("netsentinel")


logger = setup_logging()


def parse_port_range(spec):
    """Convert '1-1000' or '80,443,22' or '80' into a sorted list of ints."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.update(range(int(lo), int(hi) + 1))
        elif part:
            ports.add(int(part))
    return sorted(ports)


def expand_targets(spec):
    """Expand '10.0.0.0/24' or '10.0.0.1-50' or '10.0.0.1' to a list of IPs."""
    spec = spec.strip()
    if "/" in spec:
        # CIDR — use Python ipaddress module
        import ipaddress
        try:
            net = ipaddress.ip_network(spec, strict=False)
            return [str(ip) for ip in net.hosts()]
        except ValueError:
            return [spec]
    if "-" in spec and not spec.replace(".", "").replace("-", "").isdigit() == False:
        # Range like 10.0.0.1-50
        base, _, end = spec.rpartition(".")
        if "-" in end:
            start, stop = end.split("-", 1)
            try:
                s, e = int(start), int(stop)
                if 0 <= s <= 255 and 0 <= e <= 255:
                    return [f"{base}.{p}" for p in range(min(s, e), max(s, e) + 1)]
            except ValueError:
                pass
    return [spec]


# ----------------------------------------------------------------------------
# Core Scanner
# ----------------------------------------------------------------------------
class NetSentinel:
    """Main scanner class. Uses nmap if available, else a built-in socket scan."""

    def __init__(self, target, ports="1-1000", arguments="-sV -O",
                 backend="auto"):
        self.target = target
        self.ports = ports
        self.arguments = arguments
        self.scan_results = {}
        self.start_time = None
        self.end_time = None

        # Decide which backend to use
        self.backend = "nmap"
        self.nm = None

        # Step 1: explicit --backend choice overrides everything
        if backend == "socket":
            self.backend = "socket"
            logger.info("Backend forced to socket by user (--backend socket).")
            return

        # Step 2: check if nmap.exe is actually on PATH using shutil.which()
        nmap_path = shutil.which("nmap")
        if nmap_path:
            logger.info(f"nmap binary found at: {nmap_path}")
        else:
            logger.warning(
                "nmap binary NOT found on PATH. PATH env has these entries:"
            )
            for entry in os.environ.get("PATH", "").split(os.pathsep):
                if entry.strip():
                    logger.warning("  - " + entry)
            if backend == "nmap":
                logger.error(
                    "You forced --backend nmap but nmap is not on PATH. "
                    "Either install nmap from https://nmap.org/download and "
                    "reopen cmd, or remove --backend to let the tool fall "
                    "back to socket scanning."
                )
                raise RuntimeError("nmap not on PATH and --backend nmap was set")
            logger.warning(
                "Will try python-nmap anyway, and fall back to socket if it fails."
            )

        # Step 3: try python-nmap library, then PortScanner() init
        if not HAVE_NMAP_LIB:
            self.backend = "socket"
            logger.warning(
                "python-nmap package not installed -> using built-in socket scanner"
            )
            return
        try:
            self.nm = nmap.PortScanner()
            logger.info("python-nmap PortScanner() initialized successfully.")
        except Exception as e:
            self.backend = "socket"
            logger.warning(
                f"nmap binary not reachable ({e}) -> using built-in socket scanner"
            )
            logger.warning(
                "Install nmap from https://nmap.org/download for full "
                "OS detection, version scanning, and stealth scans."
            )
        if self.backend == "socket":
            logger.info(
                "Falling back to pure-Python TCP connect scan "
                "(no service version or OS detection available)."
            )

    # --- host discovery -----------------------------------------------------
    def discover_hosts(self):
        """Ping sweep to find live hosts."""
        logger.info(f"Host discovery on {self.target} ...")
        hosts = []
        targets = expand_targets(self.target)

        if self.backend == "nmap":
            try:
                self.nm.scan(hosts=self.target, arguments="-sn")
                for host in self.nm.all_hosts():
                    state = self.nm[host].state()
                    hosts.append({"ip": host, "state": state})
                    logger.info(f"  Host {host} -> {state}")
            except Exception as e:
                logger.error(f"nmap host discovery failed: {e}")
        else:
            # Pure-Python: just try to connect to a common port
            for ip in targets:
                alive = False
                for test_port in (80, 443, 22, 445):
                    try:
                        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                            s.settimeout(0.5)
                            if s.connect_ex((ip, test_port)) == 0:
                                alive = True
                                break
                    except Exception:
                        pass
                state = "up" if alive else "down"
                hosts.append({"ip": ip, "state": state})
                logger.info(f"  Host {ip} -> {state}")
        self.scan_results["hosts"] = hosts
        return hosts

    # --- port + service scan ------------------------------------------------
    def scan_ports(self):
        if self.backend == "nmap":
            return self._scan_ports_nmap()
        return self._scan_ports_socket()

    def _scan_ports_nmap(self):
        logger.info(f"nmap scan on {self.target}:{self.ports} ({self.arguments}) ...")
        try:
            self.nm.scan(self.target, self.ports, arguments=self.arguments)
        except Exception as e:
            logger.error(f"nmap scan failed: {e}")
            return {}

        host_data = {}
        for host in self.nm.all_hosts():
            host_data[host] = {
                "state": self.nm[host].state(),
                "hostname": self.nm[host].hostname(),
                "os": self._extract_os(host),
                "ports": self._extract_ports(host),
            }
        self.scan_results["scan"] = host_data
        return host_data

    def _extract_os(self, host):
        os_list = []
        try:
            for match in self.nm[host]["osmatch"]:
                os_list.append({
                    "name": match["name"],
                    "accuracy": match["accuracy"],
                })
        except (KeyError, TypeError):
            pass
        return os_list

    def _extract_ports(self, host):
        ports = []
        for proto in self.nm[host].all_protocols():
            for port in self.nm[host][proto].keys():
                info = self.nm[host][proto][port]
                ports.append({
                    "port": port,
                    "protocol": proto,
                    "state": info.get("state", "unknown"),
                    "service": info.get("name", "unknown"),
                    "product": info.get("product", ""),
                    "version": info.get("version", ""),
                    "extrainfo": info.get("extrainfo", ""),
                })
        return ports

    def _scan_ports_socket(self):
        """Pure-Python TCP connect scan. No service version or OS detection."""
        port_list = parse_port_range(self.ports)
        logger.info(
            f"Socket scan on {self.target}: {len(port_list)} ports "
            f"({port_list[0]}-{port_list[-1]}) using {SOCKET_WORKERS} threads ..."
        )

        targets = expand_targets(self.target)
        host_data = {}

        def probe(ip, port):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(SOCKET_TIMEOUT)
                    rc = s.connect_ex((ip, port))
                    if rc == 0:
                        # Try reverse-resolve the hostname once
                        try:
                            host_entry = socket.gethostbyaddr(ip)
                            hostname = host_entry[0]
                        except Exception:
                            hostname = ""
                        return ip, port, "open", hostname
            except Exception:
                pass
            return ip, port, "closed", ""

        # For each target IP, run all ports through a thread pool
        for ip in targets:
            open_ports = []
            closed_count = 0
            with ThreadPoolExecutor(max_workers=SOCKET_WORKERS) as pool:
                futures = [
                    pool.submit(probe, ip, p) for p in port_list
                ]
                for fut in as_completed(futures):
                    rip, rport, rstate, rhost = fut.result()
                    if rstate == "open":
                        open_ports.append(rport)
                    else:
                        closed_count += 1

            ports_out = []
            for p in sorted(open_ports):
                ports_out.append({
                    "port": p,
                    "protocol": "tcp",
                    "state": "open",
                    "service": WELL_KNOWN_SERVICES.get(p, "unknown"),
                    "product": "",
                    "version": "",
                    "extrainfo": "",
                })
            host_data[ip] = {
                "state": "up" if open_ports else "down",
                "hostname": rhost if open_ports else "",
                "os": [],
                "ports": ports_out,
            }
            logger.info(
                f"  {ip}: {len(open_ports)} open / "
                f"{closed_count} closed or filtered"
            )
        self.scan_results["scan"] = host_data
        return host_data

    # --- summary ------------------------------------------------------------
    def summary(self):
        scan = self.scan_results.get("scan", {})
        total_open = 0
        for host, data in scan.items():
            for p in data.get("ports", []):
                if p["state"] == "open":
                    total_open += 1
        return {
            "target": self.target,
            "backend": self.backend,
            "hosts_scanned": len(scan),
            "open_ports": total_open,
            "duration_sec": round((self.end_time - self.start_time), 2)
                            if self.end_time and self.start_time else 0,
        }

    # --- orchestration ------------------------------------------------------
    def run(self):
        self.start_time = time.time()
        if HAVE_RICH:
            console.rule("[bold cyan]NetSentinel - Network Reconnaissance[/]")
        logger.info(f"Scan started (backend: {self.backend})")
        self.discover_hosts()
        self.scan_ports()
        self.end_time = time.time()
        s = self.summary()
        logger.info(
            f"Scan complete: {s['hosts_scanned']} hosts, "
            f"{s['open_ports']} open ports, {s['duration_sec']}s"
        )
        return self.scan_results

    # --- report generation --------------------------------------------------
    def generate_html_report(self, output_file):
        """Render an HTML report using string concatenation (no f-strings, so
        embedded CSS curly braces don't conflict with Python)."""
        os.makedirs(REPORT_DIR, exist_ok=True)
        if not output_file:
            output_file = f"netsentinel_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        if not os.path.dirname(output_file):
            output_file = os.path.join(REPORT_DIR, output_file)

        scan = self.scan_results.get("scan", {})
        s = self.summary()

        # --- build rows HTML ---
        rows_html = ""
        for host, data in scan.items():
            ports = data.get("ports", [])
            if not ports:
                rows_html += (
                    "<tr><td>" + host + "</td><td>" +
                    (data.get("hostname") or "-") + "</td><td>-</td>"
                    "<td>-</td><td>-</td><td>-</td><td>" +
                    data.get("state", "-") + "</td></tr>"
                )
                continue
            for p in ports:
                service_full = p["service"]
                if p["product"]:
                    service_full += " (" + p["product"]
                    if p["version"]:
                        service_full += " " + p["version"]
                    service_full += ")"
                state_class = "state-open" if p["state"] == "open" else "state-closed"
                rows_html += (
                    "<tr><td>" + host + "</td>"
                    "<td>" + (data.get("hostname") or "-") + "</td>"
                    "<td>" + str(p["port"]) + "</td>"
                    "<td>" + p["protocol"] + "</td>"
                    "<td>" + service_full + "</td>"
                    "<td><span class='" + state_class + "'>" + p["state"] + "</span></td>"
                    "<td>" + (", ".join(o["name"] for o in data.get("os", [])) or "-") + "</td>"
                    "</tr>"
                )

        if not rows_html:
            rows_html = (
                "<tr><td colspan='7' style='text-align:center;color:#888;'>"
                "No scan results. Check connectivity or nmap installation.</td></tr>"
            )

        generated_on = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # --- HTML template (NO f-string, just concatenation) ---
        html = (
            "<!DOCTYPE html>\n"
            "<html lang='en'>\n"
            "<head>\n"
            "<meta charset='UTF-8'>\n"
            "<meta name='viewport' content='width=device-width, initial-scale=1.0'>\n"
            "<title>NetSentinel Report - " + self.target + "</title>\n"
            "<style>\n"
            "  * { margin: 0; padding: 0; box-sizing: border-box; }\n"
            "  body {\n"
            "    font-family: 'Segoe UI', Arial, sans-serif;\n"
            "    background: #0d1117;\n"
            "    color: #c9d1d9;\n"
            "    padding: 20px;\n"
            "  }\n"
            "  .container { max-width: 1200px; margin: auto; }\n"
            "  header {\n"
            "    background: linear-gradient(135deg, #1f6feb, #388bfd);\n"
            "    color: white;\n"
            "    padding: 30px;\n"
            "    border-radius: 10px 10px 0 0;\n"
            "    text-align: center;\n"
            "  }\n"
            "  header h1 { font-size: 28px; margin-bottom: 8px; }\n"
            "  header .subtitle { opacity: 0.9; font-size: 14px; }\n"
            "  .summary-grid {\n"
            "    display: grid;\n"
            "    grid-template-columns: repeat(4, 1fr);\n"
            "    gap: 15px;\n"
            "    background: #161b22;\n"
            "    padding: 20px;\n"
            "  }\n"
            "  .summary-card {\n"
            "    background: #21262d;\n"
            "    border-radius: 8px;\n"
            "    padding: 18px;\n"
            "    text-align: center;\n"
            "    border-left: 4px solid #1f6feb;\n"
            "  }\n"
            "  .summary-card .value {\n"
            "    font-size: 26px;\n"
            "    font-weight: bold;\n"
            "    color: #58a6ff;\n"
            "  }\n"
            "  .summary-card .label {\n"
            "    font-size: 12px;\n"
            "    color: #8b949e;\n"
            "    margin-top: 5px;\n"
            "    text-transform: uppercase;\n"
            "    letter-spacing: 1px;\n"
            "  }\n"
            "  .section { background: #161b22; padding: 20px; margin-top: 2px; }\n"
            "  .section h2 {\n"
            "    color: #58a6ff;\n"
            "    margin-bottom: 15px;\n"
            "    font-size: 18px;\n"
            "    border-bottom: 1px solid #30363d;\n"
            "    padding-bottom: 10px;\n"
            "  }\n"
            "  table {\n"
            "    width: 100%;\n"
            "    border-collapse: collapse;\n"
            "    font-size: 13px;\n"
            "  }\n"
            "  th {\n"
            "    background: #21262d;\n"
            "    color: #58a6ff;\n"
            "    padding: 12px;\n"
            "    text-align: left;\n"
            "    font-weight: 600;\n"
            "    border-bottom: 2px solid #30363d;\n"
            "  }\n"
            "  td {\n"
            "    padding: 10px 12px;\n"
            "    border-bottom: 1px solid #21262d;\n"
            "  }\n"
            "  tr:hover td { background: #1c2128; }\n"
            "  .state-open {\n"
            "    color: #3fb950;\n"
            "    font-weight: bold;\n"
            "    padding: 3px 8px;\n"
            "    background: rgba(63,185,80,0.1);\n"
            "    border-radius: 4px;\n"
            "  }\n"
            "  .state-closed {\n"
            "    color: #f85149;\n"
            "    padding: 3px 8px;\n"
            "    background: rgba(248,81,73,0.1);\n"
            "    border-radius: 4px;\n"
            "  }\n"
            "  footer {\n"
            "    background: #161b22;\n"
            "    color: #8b949e;\n"
            "    text-align: center;\n"
            "    padding: 15px;\n"
            "    border-radius: 0 0 10px 10px;\n"
            "    font-size: 12px;\n"
            "  }\n"
            "  footer a { color: #58a6ff; text-decoration: none; }\n"
            "</style>\n"
            "</head>\n"
            "<body>\n"
            "<div class='container'>\n"
            "  <header>\n"
            "    <h1>NetSentinel Reconnaissance Report</h1>\n"
            "    <div class='subtitle'>Target: " + self.target
            + " | Backend: " + s["backend"]
            + " | Generated: " + generated_on + "</div>\n"
            "  </header>\n"
            "  <div class='summary-grid'>\n"
            "    <div class='summary-card'><div class='value'>" + str(s["hosts_scanned"]) + "</div><div class='label'>Hosts Scanned</div></div>\n"
            "    <div class='summary-card'><div class='value'>" + str(s["open_ports"]) + "</div><div class='label'>Open Ports</div></div>\n"
            "    <div class='summary-card'><div class='value'>" + str(s["duration_sec"]) + "s</div><div class='label'>Duration</div></div>\n"
            "    <div class='summary-card'><div class='value'>" + self.ports + "</div><div class='label'>Port Range</div></div>\n"
            "  </div>\n"
            "  <div class='section'>\n"
            "    <h2>Detailed Findings</h2>\n"
            "    <table>\n"
            "      <thead>\n"
            "        <tr>\n"
            "          <th>Host IP</th><th>Hostname</th><th>Port</th>\n"
            "          <th>Protocol</th><th>Service</th><th>State</th><th>OS Guess</th>\n"
            "        </tr>\n"
            "      </thead>\n"
            "      <tbody>\n"
            + rows_html +
            "      </tbody>\n"
            "    </table>\n"
            "  </div>\n"
            "  <footer>\n"
            "    Generated by <strong>NetSentinel</strong> - Automated Network Reconnaissance Tool<br>\n"
            "    Backend: " + s["backend"] + " | Platform: " + platform.platform() + " | " + generated_on + "\n"
            "  </footer>\n"
            "</div>\n"
            "</body>\n"
            "</html>\n"
        )

        try:
            with open(output_file, "w", encoding="utf-8") as f:
                f.write(html)
            logger.info(f"Report saved to {output_file}")
            if HAVE_RICH:
                console.print(
                    Panel.fit(
                        f"[green]Report saved:[/green] {output_file}\n"
                        f"[cyan]Size:[/cyan] {os.path.getsize(output_file)} bytes",
                        title="Success",
                        border_style="green",
                    )
                )
            else:
                print(f"[+] Report saved: {output_file}")
            return output_file
        except Exception as e:
            logger.error(f"Failed to write report: {e}")
            print(f"[!] Failed to write report: {e}")
            return None


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------
def parse_args():
    parser = argparse.ArgumentParser(
        description="NetSentinel - Automated Network Reconnaissance & Reporting"
    )
    parser.add_argument(
        "-t", "--target",
        required=True,
        help="Target IP, range (10.0.0.0/24), '10.0.0.1-50' or hostname"
    )
    parser.add_argument(
        "-p", "--ports",
        default="1-1000",
        help="Port range to scan (default: 1-1000). Examples: '80,443,22' or '1-100'."
    )
    parser.add_argument(
        "-a", "--arguments",
        default="-sV -O",
        help="Extra nmap arguments (ignored if nmap not installed). Default: '-sV -O'."
    )
    parser.add_argument(
        "-o", "--output",
        default=None,
        help="Output HTML report file (default: reports/netsentinel_<ts>.html)"
    )
    parser.add_argument(
        "-j", "--json",
        action="store_true",
        help="Also save raw JSON results"
    )
    parser.add_argument(
        "--scan-only",
        action="store_true",
        help="Skip host discovery, treat target as a single host"
    )
    parser.add_argument(
        "--backend",
        choices=["auto", "nmap", "socket"],
        default="auto",
        help="Scan engine: auto (default) | nmap | socket (pure-Python, no install)"
    )
    return parser.parse_args()


def main():
    args = parse_args()

    if sys.platform.startswith("linux") and os.geteuid() != 0:
        logger.warning(
            "Running without root. nmap OS detection / SYN scan may be limited. "
            "Try: sudo " + " ".join(sys.argv)
        )

    scanner = NetSentinel(
        target=args.target,
        ports=args.ports,
        arguments=args.arguments,
        backend=args.backend,
    )

    if args.scan_only:
        scanner.start_time = time.time()
        scanner.scan_ports()
        scanner.end_time = time.time()
    else:
        scanner.run()

    output = scanner.generate_html_report(args.output)

    if args.json:
        os.makedirs(REPORT_DIR, exist_ok=True)
        json_path = os.path.join(
            REPORT_DIR,
            f"netsentinel_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(scanner.scan_results, f, indent=2, default=str)
        logger.info(f"JSON saved to {json_path}")

    if output:
        print(f"\n[+] Done. Open {output} in a browser to view the report.")
    else:
        print("\n[!] Report was not generated. Check logs above.")
        sys.exit(1)


if __name__ == "__main__":
    main()
