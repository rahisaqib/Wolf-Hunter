#!/usr/bin/env python3
"""
Wolf Hunter - Network Services Scanner Module
SMB, SNMP, FTP, SSH, SMTP testing using enum4linux, snmpwalk, nmap scripts, ncrack.
"""

import re
from datetime import datetime
from rich.console import Console
from rich.panel import Panel

console = Console()


class NetworkScanner:
    """Scan and test network services using Kali tools."""

    def __init__(self, target, config, result_store, tool_executor):
        self.target = target
        self.config = config
        self.results = result_store
        self.executor = tool_executor
        self.findings = []
        self.target_info = config.get("target_info", {})
        self.url = self.target_info.get("url", target)
        self.ip = self.target_info.get("ip", "")

    def run(self):
        if not self.ip:
            console.print("  [yellow]⚠ No IP address — skipping network scan[/]")
            return self.findings
        console.print(Panel("[bold cyan]🌍 Running Network Services Scan[/]", border_style="cyan"))
        open_ports = self.results.get_data("open_ports", [])
        port_nums = {p["port"] for p in open_ports}

        # SMB testing (ports 139, 445)
        if 139 in port_nums or 445 in port_nums:
            self._run_enum4linux()
            self._nmap_smb_scripts()
        # SNMP testing (port 161)
        if 161 in port_nums:
            self._run_snmpwalk()
        # FTP testing (port 21)
        if 21 in port_nums:
            self._test_ftp()
        # SSH testing (port 22)
        if 22 in port_nums:
            self._test_ssh()
        # SMTP testing (port 25, 587)
        if 25 in port_nums or 587 in port_nums:
            self._test_smtp()
        # RDP testing (port 3389)
        if 3389 in port_nums:
            self._test_rdp()
        # MySQL testing (port 3306)
        if 3306 in port_nums:
            self._test_mysql()
        # Additional nmap service scripts
        self._run_nmap_default_scripts()

        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ Network scan complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="A05:2021 - Security Misconfiguration", tool="", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "NetworkScanner", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.ip, "timestamp": datetime.now().isoformat(),
        })

    def _run_enum4linux(self):
        """Run enum4linux for SMB enumeration."""
        if not self.executor.is_available("enum4linux"):
            return
        console.print("  [cyan]Running enum4linux (SMB)...[/]")
        # -a = all simple enumeration (users, shares, groups, policy, OS, RID cycling).
        # Add -v verbose for deeper visibility into the enumeration process.
        rc, stdout, _ = self.executor.run_tool("enum4linux", ["-a", "-v", self.ip], timeout=300)
        if rc in (0, None) and stdout:
            self.results.add_data("enum4linux", stdout)
            # Check for null session
            if "session setup ok" in stdout.lower() and "anonymous" in stdout.lower():
                self._add_finding(
                    "SMB Null Session Allowed", "high",
                    "Anonymous/null SMB sessions are allowed, exposing shares and user information.",
                    evidence=stdout[:500], tool="enum4linux", cvss=7.5,
                    remediation="Disable null sessions. Restrict SMB access.",
                )
            # Check for shares
            shares = re.findall(r"\\\\[\w.]+\\(\w+)\s+", stdout)
            if shares:
                self._add_finding(
                    f"SMB Shares Enumerated ({len(shares)})", "medium",
                    f"Discovered SMB shares: {', '.join(shares[:10])}",
                    evidence=f"Shares: {shares[:10]}", tool="enum4linux", cvss=5.0,
                    remediation="Restrict share access. Remove unnecessary shares.",
                )
            # Check for users
            users = re.findall(r"user:\[(\w+)\]", stdout)
            if users:
                self._add_finding(
                    f"SMB Users Enumerated ({len(users)})", "medium",
                    f"Discovered users via SMB: {', '.join(users[:10])}",
                    evidence=f"Users: {users[:10]}", tool="enum4linux", cvss=5.0,
                    owasp="A07:2021 - Identification & Authentication Failures",
                    remediation="Restrict user enumeration. Configure RestrictAnonymous.",
                )

    def _nmap_smb_scripts(self):
        """Run nmap SMB vulnerability scripts."""
        if not self.executor.is_available("nmap"):
            return
        mode = self.config.get("scan_mode", "standard")
        # Full SMB NSE enumeration + vuln category. Deep adds domain/session/group
        # enumeration and mbenum for maximum coverage.
        if mode == "deep":
            scripts = (
                "smb-enum-shares,smb-enum-users,smb-enum-domains,smb-enum-groups,"
                "smb-enum-sessions,smb-enum-services,smb-os-discovery,smb-mbenum,"
                "smb-protocols,smb-security-mode,smb2-security-mode,smb2-capabilities,"
                "smb2-time,smb-vuln-*"
            )
            timeout = 400
        else:
            scripts = (
                "smb-enum-shares,smb-enum-users,smb-os-discovery,smb-protocols,"
                "smb-security-mode,smb2-security-mode,smb-vuln-*"
            )
            timeout = 200
        rc, stdout, _ = self.executor.run_tool(
            "nmap",
            ["-p", "139,445", "-sV", "--version-all", "--script", scripts, "-Pn", self.ip],
            timeout=timeout,
        )
        if rc in (0, None) and stdout:
            if "VULNERABLE" in stdout:
                vulns = re.findall(r"(smb-vuln-\S+).*?VULNERABLE", stdout, re.DOTALL)
                for v in vulns:
                    cve = re.search(r"(CVE-\d{4}-\d+)", stdout)
                    self._add_finding(
                        f"SMB Vulnerability: {v}", "critical",
                        f"Nmap detected SMB vulnerability: {v}",
                        evidence=v, tool="nmap", cvss=9.0,
                        cve=cve.group(1) if cve else "",
                        remediation="Apply security patches. Disable SMBv1.",
                    )
            # Check signing
            if "message_signing: disabled" in stdout.lower():
                self._add_finding(
                    "SMB Signing Disabled", "medium",
                    "SMB message signing is disabled, allowing man-in-the-middle attacks.",
                    evidence="SMB signing: disabled", tool="nmap", cvss=5.0,
                    remediation="Enable SMB signing on all systems.",
                )

    def _run_snmpwalk(self):
        """Run snmpwalk for SNMP enumeration."""
        if not self.executor.is_available("snmpwalk"):
            return
        console.print("  [cyan]Running snmpwalk (SNMP)...[/]")
        mode = self.config.get("scan_mode", "standard")
        # Try more community strings and both SNMP versions when scanning deeper.
        communities = ["public", "private", "community"]
        if mode == "deep":
            communities += ["manager", "admin", "cisco", "default", "snmp", "read", "write"]
        # Walk the full MIB tree from the root (.1) so all OIDs are enumerated,
        # trying both SNMPv2c and SNMPv1.
        versions = ["-v2c", "-v1"]
        found = False
        for community in communities:
            for version in versions:
                rc, stdout, _ = self.executor.run_tool(
                    "snmpwalk", [version, "-c", community, self.ip, ".1"], timeout=60
                )
                if rc in (0, None) and stdout and "iso." in stdout:
                    self._add_finding(
                        f"SNMP Default Community String: '{community}' ({version})", "high",
                        f"SNMP is accessible with default community string '{community}' via {version}.",
                        evidence=stdout[:300], tool="snmpwalk", cvss=7.5,
                        remediation=f"Change the SNMP community string from '{community}'. Use SNMPv3 with authentication.",
                    )
                    self.results.add_data("snmpwalk", stdout)
                    found = True
                    break
            if found:
                break

    def _test_ftp(self):
        """Test FTP for anonymous access and vulnerabilities."""
        if not self.executor.is_available("nmap"):
            return
        rc, stdout, _ = self.executor.run_tool(
            "nmap",
            ["-p", "21", "-sV", "--version-all",
             "--script", "ftp-anon,ftp-bounce,ftp-vsftpd-backdoor,ftp-proftpd-backdoor,ftp-syst,ftp-libopie",
             "-Pn", self.ip],
            timeout=120
        )
        if rc in (0, None) and stdout:
            if "Anonymous FTP login allowed" in stdout:
                self._add_finding(
                    "FTP Anonymous Login Allowed", "high",
                    "FTP server allows anonymous login.",
                    evidence="Anonymous FTP login allowed", tool="nmap", cvss=7.0,
                    remediation="Disable anonymous FTP access unless explicitly required.",
                )
            if "VULNERABLE" in stdout or "backdoor" in stdout.lower():
                self._add_finding(
                    "FTP Server Vulnerability Detected", "critical",
                    "FTP server has a known vulnerability or backdoor.",
                    evidence=stdout[:500], tool="nmap", cvss=9.8,
                    remediation="Update FTP server software immediately.",
                )

    def _test_ssh(self):
        """Test SSH configuration."""
        if not self.executor.is_available("nmap"):
            return
        rc, stdout, _ = self.executor.run_tool(
            "nmap",
            ["-p", "22", "-sV", "--version-all",
             "--script", "ssh2-enum-algos,ssh-auth-methods,ssh-hostkey,ssh-run,sshv1,ssh-publickey-acceptance",
             "-Pn", self.ip],
            timeout=120
        )
        if rc in (0, None) and stdout:
            self.results.add_data("ssh_scan", stdout)
            # Check for weak algorithms
            weak_algos = ["arcfour", "arcfour128", "arcfour256", "3des-cbc",
                           "blowfish-cbc", "cast128-cbc", "des-cbc"]
            for algo in weak_algos:
                if algo in stdout.lower():
                    self._add_finding(
                        f"SSH Weak Algorithm: {algo}", "medium",
                        f"SSH server supports weak cipher algorithm: {algo}",
                        evidence=f"Algorithm: {algo}", tool="nmap", cvss=5.0,
                        remediation=f"Disable {algo} in SSH configuration.",
                    )
                    break
            # Check auth methods
            if "password" in stdout.lower():
                self._add_finding(
                    "SSH Password Authentication Enabled", "info",
                    "SSH allows password authentication. Consider key-based only.",
                    evidence="SSH auth method: password", tool="nmap",
                    remediation="Disable password authentication. Use SSH key pairs.",
                )

    def _test_smtp(self):
        """Test SMTP for open relay and user enumeration."""
        if not self.executor.is_available("nmap"):
            return
        # Probe both standard SMTP and submission ports with the full SMTP NSE set.
        rc, stdout, _ = self.executor.run_tool(
            "nmap",
            ["-p", "25,465,587", "-sV", "--version-all",
             "--script", "smtp-open-relay,smtp-enum-users,smtp-commands,smtp-vuln-cve2010-4344,smtp-vuln-cve2011-1720,smtp-vuln-cve2011-1764,smtp-ntlm-info,smtp-strangeport",
             "-Pn", self.ip],
            timeout=120
        )
        if rc in (0, None) and stdout:
            if "open-relay" in stdout.lower() and ("is an open relay" in stdout.lower() or "VULNERABLE" in stdout):
                self._add_finding(
                    "SMTP Open Relay", "high",
                    "SMTP server is an open relay, allowing anyone to send emails through it.",
                    evidence=stdout[:300], tool="nmap", cvss=7.0,
                    remediation="Configure SMTP to only accept mail from authorized users/hosts.",
                )
            if "users found" in stdout.lower() or "VRFY" in stdout:
                self._add_finding(
                    "SMTP User Enumeration", "medium",
                    "SMTP server allows user enumeration via VRFY/EXPN commands.",
                    evidence=stdout[:300], tool="nmap", cvss=5.0,
                    remediation="Disable VRFY and EXPN commands in SMTP configuration.",
                )

    def _test_rdp(self):
        """Test RDP for vulnerabilities."""
        if not self.executor.is_available("nmap"):
            return
        rc, stdout, _ = self.executor.run_tool(
            "nmap",
            ["-p", "3389", "-sV", "--version-all",
             "--script", "rdp-vuln-ms12-020,rdp-enum-encryption,rdp-ntlm-info",
             "-Pn", self.ip],
            timeout=120
        )
        if rc in (0, None) and stdout:
            if "VULNERABLE" in stdout:
                self._add_finding(
                    "RDP Vulnerability (MS12-020 / BlueKeep)", "critical",
                    "RDP server has a critical vulnerability.",
                    evidence=stdout[:500], tool="nmap", cvss=9.8,
                    remediation="Apply security patches immediately. Restrict RDP access via firewall/VPN.",
                )
            if "NLA" not in stdout and "HYBRID" not in stdout:
                self._add_finding(
                    "RDP Network Level Authentication Disabled", "medium",
                    "NLA is not required for RDP, reducing protection against brute force.",
                    evidence="NLA not detected", tool="nmap", cvss=5.0,
                    remediation="Enable Network Level Authentication for RDP.",
                )

    def _test_mysql(self):
        """Test MySQL for remote access issues."""
        if not self.executor.is_available("nmap"):
            return
        rc, stdout, _ = self.executor.run_tool(
            "nmap",
            ["-p", "3306", "-sV", "--version-all",
             "--script", "mysql-info,mysql-enum,mysql-empty-password,mysql-vuln-cve2012-2122,mysql-databases,mysql-variables,mysql-users,mysql-audit",
             "-Pn", self.ip],
            timeout=120
        )
        if rc in (0, None) and stdout:
            if "empty password" in stdout.lower():
                self._add_finding(
                    "MySQL Empty Root Password", "critical",
                    "MySQL root account has no password set.",
                    evidence=stdout[:300], tool="nmap", cvss=9.8,
                    remediation="Set a strong password for all MySQL accounts.",
                )
            if "VULNERABLE" in stdout:
                self._add_finding(
                    "MySQL Vulnerability Detected", "critical",
                    "MySQL has a known vulnerability.",
                    evidence=stdout[:500], tool="nmap", cvss=9.0,
                    remediation="Update MySQL to the latest patched version.",
                )

    def _run_nmap_default_scripts(self):
        """Run nmap default scripts on all open ports."""
        if not self.executor.is_available("nmap"):
            return
        mode = self.config.get("scan_mode", "standard")
        if mode == "quick":
            return  # Skip in quick mode
        open_ports = self.results.get_data("open_ports", [])
        if not open_ports:
            return
        port_list = ",".join([str(p["port"]) for p in open_ports[:20]])
        # Deep runs default + discovery + vuln NSE categories across all open ports;
        # standard keeps default + safe. Both add all-version probes.
        if mode == "deep":
            script_arg = "--script=default,discovery,vuln"
            timeout = 700
        else:
            script_arg = "--script=default,safe"
            timeout = 400
        rc, stdout, _ = self.executor.run_tool(
            "nmap",
            ["-p", port_list, "-sV", "--version-all", script_arg, "--reason", "-Pn", self.ip],
            timeout=timeout,
        )
        if rc in (0, None) and stdout:
            self.results.add_data("nmap_default_scripts", stdout)
