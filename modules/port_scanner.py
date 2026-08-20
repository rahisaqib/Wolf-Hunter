#!/usr/bin/env python3
"""
Wolf Hunter - Port Scanner Module
TCP/UDP port scanning with nmap and masscan integration.
"""

import re
from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()

# Ports considered high-risk when exposed
HIGH_RISK_PORTS = {
    21: ("FTP", "high"), 22: ("SSH", "medium"), 23: ("Telnet", "critical"),
    25: ("SMTP", "medium"), 53: ("DNS", "low"), 110: ("POP3", "medium"),
    111: ("RPCbind", "high"), 135: ("MSRPC", "high"), 139: ("NetBIOS", "high"),
    143: ("IMAP", "medium"), 445: ("SMB", "high"), 512: ("rexec", "critical"),
    513: ("rlogin", "critical"), 514: ("rsh", "critical"),
    1433: ("MSSQL", "critical"), 1521: ("Oracle", "critical"),
    2049: ("NFS", "high"), 2375: ("Docker API", "critical"),
    2376: ("Docker API TLS", "high"), 3306: ("MySQL", "critical"),
    3389: ("RDP", "high"), 5432: ("PostgreSQL", "critical"),
    5900: ("VNC", "high"), 5984: ("CouchDB", "high"),
    6379: ("Redis", "critical"), 6443: ("K8s API", "critical"),
    8080: ("HTTP Proxy", "medium"), 8443: ("HTTPS Alt", "low"),
    9200: ("Elasticsearch", "critical"), 9300: ("Elasticsearch", "critical"),
    11211: ("Memcached", "critical"), 27017: ("MongoDB", "critical"),
    27018: ("MongoDB", "critical"),
}


class PortScanner:
    """Port scanning with nmap and masscan."""

    def __init__(self, target, config, result_store, tool_executor):
        self.target = target
        self.config = config
        self.results = result_store
        self.executor = tool_executor
        self.findings = []
        self.target_info = config.get("target_info", {})
        self.ip = self.target_info.get("ip", "")

    def run(self):
        console.print(Panel("[bold cyan]🔌 Running Port Scanner[/]", border_style="cyan"))
        if not self.ip:
            console.print("  [yellow]⚠ No IP address available, skipping port scan[/]")
            return self.findings

        self._tcp_scan()
        if self.config.get("scan_mode") == "deep":
            self._udp_scan()

        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ Port scan complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="", tool="", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "PortScanner", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint, "timestamp": datetime.now().isoformat(),
        })

    def _tcp_scan(self):
        mode = self.config.get("scan_mode", "standard")
        if mode == "quick":
            # Light/fast advanced set: default scripts + moderate version intensity.
            nmap_args = [
                "-sS", "-sV", "-sC", "--version-intensity", "5",
                "-T4", "--top-ports", "100", "-Pn", self.ip,
            ]
        elif mode == "deep":
            # Maximum: full port range, aggressive (-A = OS+version+scripts+traceroute),
            # all version probes, OS guessing, and vuln/discovery NSE categories.
            nmap_args = [
                "-sS", "-A", "-p-", "--version-all", "--osscan-guess",
                "--script", "default,safe,vuln,discovery,version",
                "--script-args", "http.useragent=Mozilla/5.0",
                "--traceroute", "--reason", "-T3", "-Pn", self.ip,
            ]
        else:
            # Solid: OS detection with guessing, all version probes, default+safe+vuln NSE.
            nmap_args = [
                "-sS", "-sV", "-sC", "-O", "--osscan-guess", "--version-all",
                "--script", "default,safe,vuln",
                "-T3", "--top-ports", "2000", "-Pn", self.ip,
            ]

        timeout = {"quick": 120, "standard": 500, "deep": 1200}.get(mode, 500)
        rc, stdout, stderr = self.executor.run_tool("nmap", nmap_args, timeout=timeout)

        if rc in (0, None) and stdout:
            self.results.add_data("nmap_output", stdout)
            open_ports = self._parse_nmap_output(stdout)
            self.results.add_data("open_ports", open_ports)

            # Display ports table
            if open_ports:
                table = Table(title=f"Open Ports ({len(open_ports)})", show_lines=False, border_style="cyan")
                table.add_column("Port", style="bold cyan", min_width=8)
                table.add_column("Protocol", min_width=6)
                table.add_column("State", min_width=8)
                table.add_column("Service", min_width=12)
                table.add_column("Version", style="dim")

                for p in open_ports:
                    table.add_row(
                        str(p["port"]), p["protocol"], p["state"],
                        p["service"], p.get("version", "")
                    )
                console.print(table)

            # Generate findings for high-risk ports
            for p in open_ports:
                port_num = p["port"]
                if port_num in HIGH_RISK_PORTS:
                    service_name, risk_level = HIGH_RISK_PORTS[port_num]
                    self._add_finding(
                        f"High-Risk Port Open: {port_num}/{service_name}",
                        risk_level,
                        f"Port {port_num} ({service_name}) is open. Service: {p['service']} {p.get('version', '')}",
                        evidence=f"Port: {port_num}\nService: {p['service']}\nVersion: {p.get('version', 'unknown')}",
                        remediation=f"Review if port {port_num} ({service_name}) needs to be exposed. Close or restrict access if not required.",
                        owasp="A05:2021 - Security Misconfiguration",
                        tool="nmap", endpoint=f"{self.ip}:{port_num}",
                        cvss={"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 2.0}.get(risk_level, 5.0),
                    )

            # Check OS detection
            os_match = re.search(r"OS details:\s*(.+)", stdout)
            if os_match:
                self.results.add_data("os_detection", os_match.group(1))
                self._add_finding(
                    "Operating System Detected", "info",
                    f"OS fingerprinting identified: {os_match.group(1)}",
                    evidence=os_match.group(0), tool="nmap",
                )

    def _udp_scan(self):
        # Deep-mode UDP scan: add service/version detection and UDP-relevant NSE
        # scripts (default + version) with all version probes for maximum enumeration.
        rc, stdout, _ = self.executor.run_tool(
            "nmap",
            [
                "-sU", "-sV", "--version-all", "-T4", "--top-ports", "50",
                "--script", "default,version,discovery,snmp-*,dns-*,ntp-*",
                "--reason", "-Pn", self.ip,
            ],
            timeout=900,
        )
        if rc in (0, None) and stdout:
            udp_ports = self._parse_nmap_output(stdout)
            if udp_ports:
                existing = self.results.get_data("open_ports", [])
                for p in udp_ports:
                    p["protocol"] = "udp"
                    existing.append(p)
                self.results.add_data("open_ports", existing)

    def _parse_nmap_output(self, output):
        """Parse nmap text output to extract open ports."""
        ports = []
        port_pattern = re.compile(
            r"(\d+)/(tcp|udp)\s+(open|open\|filtered)\s+(\S+)\s*(.*)"
        )
        for line in output.splitlines():
            match = port_pattern.match(line.strip())
            if match:
                ports.append({
                    "port": int(match.group(1)),
                    "protocol": match.group(2),
                    "state": match.group(3),
                    "service": match.group(4),
                    "version": match.group(5).strip(),
                })
        return ports
