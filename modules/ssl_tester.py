#!/usr/bin/env python3
"""
Wolf Hunter - SSL/TLS Tester Module
Full SSL/TLS security testing using sslscan, sslyze, testssl.sh, and manual checks.
"""

import re
import ssl
import socket
import requests
from datetime import datetime, timezone
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()


class SSLTester:
    """Comprehensive SSL/TLS security testing."""

    def __init__(self, target, config, result_store, tool_executor):
        self.target = target
        self.config = config
        self.results = result_store
        self.executor = tool_executor
        self.findings = []
        self.target_info = config.get("target_info", {})
        self.url = self.target_info.get("url", target)
        self.hostname = self.target_info.get("hostname", "")
        self.port = self.target_info.get("port", 443)
        self.ip = self.target_info.get("ip", "")

    def run(self):
        if not self.target_info.get("is_https"):
            console.print("  [yellow]⚠ Target does not use HTTPS — reporting as finding[/]")
            self._add_finding(
                "No HTTPS Encryption", "high",
                "The target does not use HTTPS. All traffic is transmitted in plaintext.",
                remediation="Enable HTTPS with a valid TLS certificate from a trusted CA.",
                owasp="A02:2021 - Cryptographic Failures", cvss=7.5,
            )
            self.results.add_findings(self.findings)
            return self.findings

        console.print(Panel("[bold cyan]🔒 Running SSL/TLS Security Testing[/]", border_style="cyan"))
        self._manual_ssl_check()
        self._run_sslscan()
        self._run_sslyze()
        self._run_testssl()
        self._check_certificate()
        self._test_heartbleed()
        self._test_mixed_content()
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ SSL/TLS testing complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="A02:2021 - Cryptographic Failures", tool="SSL Tester", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "SSLTester", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url, "timestamp": datetime.now().isoformat(),
        })

    def _manual_ssl_check(self):
        """Manual SSL/TLS checks using Python ssl module."""
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((self.hostname, self.port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.hostname) as ssock:
                    cert = ssock.getpeercert(binary_form=False)
                    protocol = ssock.version()
                    cipher = ssock.cipher()

                    self.results.add_data("ssl_protocol", protocol)
                    self.results.add_data("ssl_cipher", cipher)

                    # Check protocol version
                    if protocol in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.0"):
                        self._add_finding(
                            f"Deprecated SSL/TLS Protocol: {protocol}", "high",
                            f"Server supports {protocol} which is deprecated and insecure.",
                            evidence=f"Protocol: {protocol}", cvss=7.0,
                            remediation="Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1. Only allow TLS 1.2+.",
                        )
                    elif protocol == "TLSv1.1":
                        self._add_finding(
                            "Deprecated TLS 1.1 Protocol", "medium",
                            "Server supports TLS 1.1 which is deprecated.",
                            evidence=f"Protocol: {protocol}", cvss=5.0,
                            remediation="Disable TLS 1.1. Only allow TLS 1.2 and TLS 1.3.",
                        )

                    # Check cipher strength
                    if cipher:
                        cipher_name, _, bits = cipher
                        if bits and bits < 128:
                            self._add_finding(
                                f"Weak Cipher: {cipher_name} ({bits}-bit)", "high",
                                f"Weak cipher suite with only {bits}-bit encryption.",
                                evidence=f"Cipher: {cipher_name}, Bits: {bits}", cvss=6.5,
                                remediation="Configure strong cipher suites with at least 128-bit encryption.",
                            )
                        weak_ciphers = ["RC4", "DES", "3DES", "NULL", "EXPORT", "anon"]
                        if any(wc in cipher_name.upper() for wc in weak_ciphers):
                            self._add_finding(
                                f"Insecure Cipher Suite: {cipher_name}", "high",
                                f"Server uses an insecure cipher suite: {cipher_name}.",
                                evidence=f"Cipher: {cipher_name}", cvss=7.0,
                                remediation="Remove weak cipher suites (RC4, DES, 3DES, NULL, EXPORT, anon).",
                            )
        except Exception as e:
            console.print(f"  [yellow]⚠ Manual SSL check error: {e}[/]")

    def _check_certificate(self):
        """Check certificate validity, expiry, and chain."""
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((self.hostname, self.port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.hostname) as ssock:
                    cert = ssock.getpeercert()
                    # Check expiry
                    not_after = cert.get("notAfter", "")
                    if not_after:
                        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                        days_remaining = (expiry - datetime.now()).days
                        if days_remaining < 0:
                            self._add_finding(
                                "SSL Certificate Expired", "critical",
                                f"Certificate expired {abs(days_remaining)} days ago on {not_after}.",
                                evidence=f"Expiry: {not_after}", cvss=9.0,
                                remediation="Renew the SSL certificate immediately.",
                            )
                        elif days_remaining < 30:
                            self._add_finding(
                                f"SSL Certificate Expiring Soon ({days_remaining} days)", "medium",
                                f"Certificate expires on {not_after} ({days_remaining} days remaining).",
                                evidence=f"Expiry: {not_after}", cvss=4.0,
                                remediation="Renew the SSL certificate before it expires.",
                            )
                    # Check subject
                    subject = dict(x[0] for x in cert.get("subject", []))
                    cn = subject.get("commonName", "")
                    san = [entry[1] for entry in cert.get("subjectAltName", []) if entry[0] == "DNS"]
                    if cn and self.hostname not in cn and "*" not in cn:
                        if not any(self.hostname in s or self._wildcard_match(s, self.hostname) for s in san):
                            self._add_finding(
                                "SSL Certificate Hostname Mismatch", "medium",
                                f"Certificate CN ({cn}) doesn't match hostname ({self.hostname}).",
                                evidence=f"CN: {cn}\nSAN: {san}\nHostname: {self.hostname}", cvss=5.0,
                                remediation="Issue a certificate with the correct hostname or add it to SAN.",
                            )
        except ssl.SSLCertVerificationError as e:
            self._add_finding(
                "SSL Certificate Verification Failed", "high",
                f"Certificate verification failed: {e}",
                evidence=str(e), cvss=7.0,
                remediation="Use a certificate from a trusted Certificate Authority.",
            )
        except Exception:
            pass

    def _wildcard_match(self, pattern, hostname):
        if pattern.startswith("*."):
            return hostname.endswith(pattern[1:]) or hostname == pattern[2:]
        return pattern == hostname

    def _run_sslscan(self):
        """Run sslscan for comprehensive SSL analysis."""
        if not self.executor.is_available("sslscan"):
            return
        target_str = f"{self.hostname}:{self.port}"
        mode = self.config.get("scan_mode", "standard")
        # Push sslscan to probe all protocols, certificate/CA details, all ciphers,
        # and the full set of vulnerability checks (heartbleed, compression, fallback).
        sslscan_args = ["--no-colour"]
        if mode != "quick":
            sslscan_args += [
                "--show-certificate", "--show-client-cas", "--show-ciphers",
                "--ssl2", "--ssl3", "--tls-all", "--starttls-auto",
                "--heartbleed", "--compression", "--fallback",
            ]
        sslscan_args.append(target_str)
        rc, stdout, _ = self.executor.run_tool("sslscan", sslscan_args, timeout=300)
        if rc in (0, None) and stdout:
            self.results.add_data("sslscan_output", stdout)
            # Parse for weak protocols/ciphers
            if "SSLv2" in stdout and "Enabled" in stdout:
                self._add_finding("SSLv2 Enabled", "critical", "SSLv2 is enabled — critically insecure.",
                                   evidence="sslscan detected SSLv2 support", tool="sslscan", cvss=9.0)
            if "SSLv3" in stdout and "Enabled" in stdout:
                self._add_finding("SSLv3 Enabled (POODLE)", "high", "SSLv3 is enabled — vulnerable to POODLE.",
                                   evidence="sslscan detected SSLv3 support", tool="sslscan", cvss=7.5, cve="CVE-2014-3566")
            if "TLSv1.0" in stdout and "enabled" in stdout.lower():
                self._add_finding("TLS 1.0 Enabled", "medium", "TLS 1.0 is deprecated and should be disabled.",
                                   evidence="sslscan detected TLS 1.0 support", tool="sslscan", cvss=5.0)
            # Check for weak ciphers
            for line in stdout.splitlines():
                if any(wc in line.upper() for wc in ["RC4", "DES", "NULL", "EXPORT"]):
                    if "accepted" in line.lower() or "enabled" in line.lower():
                        self._add_finding(f"Weak Cipher Accepted: {line.strip()}", "medium",
                                           "Server accepts a weak cipher suite.", evidence=line.strip(),
                                           tool="sslscan", cvss=5.0)
                        break

    def _run_sslyze(self):
        """Run sslyze for advanced SSL testing."""
        if not self.executor.is_available("sslyze"):
            return
        target_str = f"{self.hostname}:{self.port}"
        mode = self.config.get("scan_mode", "standard")
        # quick keeps the --regular shortcut; standard/deep enumerate every explicit
        # probe so ALL protocol, cert, renegotiation, resumption and vuln checks run.
        if mode == "quick":
            sslyze_args = [target_str, "--regular"]
        else:
            sslyze_args = [
                target_str, "--certinfo",
                "--tlsv1", "--tlsv1_1", "--tlsv1_2", "--tlsv1_3", "--sslv2", "--sslv3",
                "--reneg", "--resum", "--heartbleed", "--robot", "--compression",
                "--fallback", "--early_data", "--openssl_ccs",
            ]
        timeout = {"quick": 120, "standard": 400, "deep": 900}.get(mode, 400)
        rc, stdout, _ = self.executor.run_tool("sslyze", sslyze_args, timeout=timeout)
        if rc in (0, None) and stdout:
            self.results.add_data("sslyze_output", stdout)
            if "VULNERABLE" in stdout:
                vulns = re.findall(r"(\w+[\w\s]*?)\s*VULNERABLE", stdout)
                for v in vulns:
                    self._add_finding(f"SSL Vulnerability: {v.strip()}", "high",
                                       f"sslyze detected: {v.strip()}", evidence=v.strip(),
                                       tool="sslyze", cvss=7.5)

    def _run_testssl(self):
        """Run testssl.sh for thorough SSL testing."""
        if not self.executor.is_available("testssl"):
            # Try testssl.sh
            if not self.executor.is_available("testssl.sh"):
                return
            tool_name = "testssl.sh"
        else:
            tool_name = "testssl"
        target_str = f"{self.hostname}:{self.port}"
        mode = self.config.get("scan_mode", "standard")
        # Base args keep the quiet/no-colour output the parser relies on.
        testssl_args = ["--quiet", "--color", "0"]
        if mode == "deep":
            # --full runs every check; -U adds ALL vulnerability tests.
            testssl_args += ["--full", "-U"]
        elif mode == "standard":
            # Explicit set: protocols, ciphers, headers, vulnerabilities,
            # server preferences and certificate.
            testssl_args += ["-p", "-s", "-h", "-U", "-S", "-P", "-c"]
        testssl_args.append(target_str)
        timeout = {"quick": 300, "standard": 600, "deep": 900}.get(mode, 600)
        rc, stdout, _ = self.executor.run_tool(tool_name, testssl_args, timeout=timeout)
        if rc in (0, None) and stdout:
            self.results.add_data("testssl_output", stdout)
            # Parse for vulnerabilities
            vuln_patterns = ["VULNERABLE", "NOT ok", "WARN", "CRITICAL"]
            for line in stdout.splitlines():
                if any(p in line for p in vuln_patterns) and "not vulnerable" not in line.lower():
                    if "CVE-" in line:
                        cve = re.search(r"(CVE-\d{4}-\d+)", line)
                        self._add_finding(f"testssl: {line.strip()[:80]}", "high",
                                           line.strip(), tool="testssl",
                                           cve=cve.group(1) if cve else "", cvss=7.0)

    def _test_heartbleed(self):
        """Test for Heartbleed vulnerability."""
        if self.executor.is_available("nmap"):
            rc, stdout, _ = self.executor.run_tool(
                "nmap", ["-p", str(self.port), "--script", "ssl-heartbleed", "-Pn", self.hostname],
                timeout=60
            )
            if rc in (0, None) and stdout and "VULNERABLE" in stdout:
                self._add_finding(
                    "Heartbleed Vulnerability (CVE-2014-0160)", "critical",
                    "Server is vulnerable to Heartbleed, allowing attackers to read server memory.",
                    evidence="nmap ssl-heartbleed script confirmed vulnerability",
                    tool="nmap", cvss=9.8, cve="CVE-2014-0160",
                    remediation="Update OpenSSL immediately. Regenerate all certificates and keys.",
                )

    def _test_mixed_content(self):
        """Check for mixed content issues on HTTPS pages."""
        try:
            resp = requests.get(self.url, timeout=10, verify=False, headers={"User-Agent": "WolfHunter/1.0"})
            import re as regex
            http_resources = regex.findall(r'(?:src|href|action)=["\']http://[^"\']+["\']', resp.text, re.IGNORECASE)
            if http_resources:
                self._add_finding(
                    f"Mixed Content Issues ({len(http_resources)} resources)", "medium",
                    "HTTPS page loads resources over insecure HTTP connections.",
                    evidence="\n".join(http_resources[:10]),
                    remediation="Serve all resources over HTTPS. Use Content-Security-Policy: upgrade-insecure-requests.",
                    cvss=4.0,
                )
        except Exception:
            pass
