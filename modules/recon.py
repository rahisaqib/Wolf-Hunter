#!/usr/bin/env python3
"""
Wolf Hunter - Reconnaissance Module
WHOIS, DNS, subdomains, SSL, WAF detection, and information gathering.
"""

import re
from datetime import datetime
from rich.console import Console
from rich.panel import Panel

console = Console()


class ReconModule:
    """Comprehensive reconnaissance and information gathering."""

    def __init__(self, target, config, result_store, tool_executor):
        self.target = target
        self.config = config
        self.results = result_store
        self.executor = tool_executor
        self.findings = []
        self.target_info = config.get("target_info", {})

    def run(self):
        console.print(Panel("[bold cyan]🔍 Running Reconnaissance Module[/]", border_style="cyan"))
        self._whois_lookup()
        self._dns_enum()
        self._subdomain_enum()
        self._http_headers_analysis()
        self._ssl_check()
        self._waf_detection()
        self._email_harvest()
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ Recon complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="", tool="", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "ReconModule", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint, "timestamp": datetime.now().isoformat(),
        })

    def _whois_lookup(self):
        hostname = self.target_info.get("hostname", "")
        if not hostname or self.target_info.get("is_ip"):
            return

        rc, stdout, stderr = self.executor.run_tool("whois", [hostname])
        if rc == 0 and stdout:
            self.results.add_data("whois", stdout)
            # Check for useful info
            registrar = ""
            for line in stdout.splitlines():
                if "Registrar:" in line:
                    registrar = line.split(":", 1)[-1].strip()
                    break
            if registrar:
                self._add_finding(
                    "WHOIS Information Gathered", "info",
                    f"Domain registration information retrieved for {hostname}.",
                    evidence=f"Registrar: {registrar}\n(Full WHOIS in scan data)",
                    tool="whois", endpoint=hostname,
                )

    def _dns_enum(self):
        hostname = self.target_info.get("hostname", "")
        if not hostname:
            return

        mode = self.config.get("scan_mode", "standard")

        # Advanced dig: expanded record types (ANY, CAA, SRV added), +dnssec on every
        # query, and +noall +answer +authority for authoritative-section lookups.
        dns_records = {}
        record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA", "SRV", "ANY"]
        for rtype in record_types:
            # Keep +short (parser depends on it) but add +dnssec for DNSSEC records.
            rc, stdout, _ = self.executor.run_tool("dig", [hostname, rtype, "+short", "+dnssec"], timeout=45)
            if rc == 0 and stdout.strip():
                dns_records[rtype] = [l.strip() for l in stdout.strip().splitlines() if l.strip()]

        self.results.add_data("dns_records", dns_records)

        # DNSSEC detection: query DNSKEY/RRSIG with authoritative answer section.
        rc, dnssec_out, _ = self.executor.run_tool("dig", [hostname, "DNSKEY", "+dnssec", "+noall", "+answer", "+authority"], timeout=45)
        if rc == 0 and dnssec_out:
            self.results.add_data("dnssec", dnssec_out)
            if "DNSKEY" in dnssec_out or "RRSIG" in dnssec_out:
                self._add_finding(
                    "DNSSEC Enabled", "info",
                    f"DNSSEC signing records (DNSKEY/RRSIG) were found for {hostname}.",
                    evidence=dnssec_out[:500], tool="dig", endpoint=hostname,
                )

        # Deep mode: reverse DNS (-x) lookups on resolved A/AAAA IPs.
        if mode == "deep":
            resolved_ips = dns_records.get("A", []) + dns_records.get("AAAA", [])
            ptr_records = {}
            for ip in resolved_ips[:10]:
                rc, ptr_out, _ = self.executor.run_tool("dig", ["-x", ip, "+short"], timeout=30)
                if rc == 0 and ptr_out.strip():
                    ptr_records[ip] = [l.strip() for l in ptr_out.strip().splitlines() if l.strip()]
            if ptr_records:
                self.results.add_data("reverse_dns", ptr_records)

        if dns_records:
            evidence_lines = []
            for rtype, records in dns_records.items():
                evidence_lines.append(f"  {rtype}: {', '.join(records[:5])}")
            self._add_finding(
                "DNS Records Enumerated", "info",
                f"DNS records discovered for {hostname}.",
                evidence="\n".join(evidence_lines),
                tool="dig", endpoint=hostname,
            )

        # Check for zone transfer
        ns_records = dns_records.get("NS", [])
        for ns in ns_records[:3]:
            ns = ns.rstrip(".")
            rc, stdout, _ = self.executor.run_tool("dig", ["AXFR", hostname, f"@{ns}"], timeout=30)
            if rc == 0 and stdout and "XFR size" in stdout:
                self._add_finding(
                    "DNS Zone Transfer Allowed", "high",
                    f"DNS zone transfer is allowed from nameserver {ns}. This exposes all DNS records.",
                    evidence=stdout[:500],
                    remediation="Restrict zone transfers to authorized secondary DNS servers only.",
                    owasp="A05:2021 - Security Misconfiguration",
                    tool="dig", endpoint=ns, cvss=5.3,
                )

        # Run dnsrecon if available. Scale enumeration types by mode:
        #   quick    -> std
        #   standard -> std,srv
        #   deep     -> std,srv,brt,axfr with subdomain brute wordlist (-D)
        # Add --threads 10 and -j JSON output (text parsing preserved via add_data).
        if self.executor.is_available("dnsrecon"):
            import os as _os
            if mode == "quick":
                dnsrecon_types = "std"
            elif mode == "deep":
                dnsrecon_types = "std,srv,brt,axfr"
            else:
                dnsrecon_types = "std,srv"

            dnsrecon_args = ["-d", hostname, "-t", dnsrecon_types, "--threads", "10"]

            # For brute force (deep) supply a subdomain wordlist via -D.
            if "brt" in dnsrecon_types:
                wordlist = None
                for path in [
                    "/usr/share/dnsrecon/namelist.txt",
                    "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
                    "/usr/share/wordlists/dnsmap.txt",
                ]:
                    if _os.path.exists(path):
                        wordlist = path
                        break
                if not wordlist:
                    # Fall back to a small builtin namelist written to /tmp.
                    builtin = ["www", "mail", "ftp", "webmail", "admin", "api", "dev",
                               "staging", "test", "vpn", "portal", "ns1", "ns2", "smtp",
                               "secure", "shop", "blog", "app", "m", "cdn"]
                    wordlist = "/tmp/wh_dnsrecon_names.txt"
                    try:
                        with open(wordlist, "w") as _f:
                            _f.write("\n".join(builtin))
                    except Exception:
                        wordlist = None
                if wordlist:
                    dnsrecon_args.extend(["-D", wordlist])

            dnsrecon_timeout = 400 if mode == "deep" else 150
            rc, stdout, _ = self.executor.run_tool("dnsrecon", dnsrecon_args, timeout=dnsrecon_timeout)
            if rc == 0 and stdout:
                self.results.add_data("dnsrecon", stdout)

    def _subdomain_enum(self):
        hostname = self.target_info.get("hostname", "")
        if not hostname or self.target_info.get("is_ip"):
            return

        mode = self.config.get("scan_mode", "standard")
        subdomains = set()

        # subfinder: -all uses every source; -recursive follows discovered subdomains
        # (deep only); -timeout 30 raises per-source timeout. -silent kept for parsing.
        if self.executor.is_available("subfinder"):
            subfinder_args = ["-d", hostname, "-all", "-timeout", "30", "-silent"]
            if mode == "deep":
                subfinder_args.append("-recursive")
            subfinder_timeout = 300 if mode == "deep" else 150
            rc, stdout, _ = self.executor.run_tool("subfinder", subfinder_args, timeout=subfinder_timeout)
            if rc == 0 and stdout:
                for line in stdout.strip().splitlines():
                    sub = line.strip()
                    if sub and "." in sub:
                        subdomains.add(sub)

        # amass: passive for standard (fast), active + brute enumeration for deep.
        # -timeout scales the enum runtime; -src annotates the source per result.
        if self.executor.is_available("amass") and mode in ("standard", "deep"):
            if mode == "deep":
                # Active enumeration + brute forcing, richest technique set.
                amass_args = ["enum", "-active", "-brute", "-d", hostname, "-timeout", "10", "-src"]
                amass_timeout = 700
            else:
                amass_args = ["enum", "-passive", "-d", hostname, "-timeout", "5", "-src"]
                amass_timeout = 350
            rc, stdout, _ = self.executor.run_tool("amass", amass_args, timeout=amass_timeout)
            if rc == 0 and stdout:
                for line in stdout.strip().splitlines():
                    sub = line.strip()
                    if sub and "." in sub:
                        subdomains.add(sub)

        if subdomains:
            self.results.add_data("subdomains", list(subdomains))
            self._add_finding(
                f"Subdomains Discovered ({len(subdomains)})", "info",
                f"Found {len(subdomains)} subdomains for {hostname}.",
                evidence="\n".join(sorted(subdomains)[:30]),
                tool="subfinder/amass", endpoint=hostname,
            )

    def _http_headers_analysis(self):
        headers = self.target_info.get("response_headers", {})
        if not headers:
            return

        # Check for information leakage in headers
        server = headers.get("Server", "")
        if server and any(v in server for v in ["/", ".", "Ubuntu", "Debian", "CentOS", "Win"]):
            self._add_finding(
                "Server Version Disclosure", "low",
                f"The server reveals its version in the Server header: {server}",
                evidence=f"Server: {server}",
                remediation="Configure the web server to suppress version information in the Server header.",
                owasp="A05:2021 - Security Misconfiguration",
                tool="curl", cvss=2.0,
            )

        powered_by = headers.get("X-Powered-By", "")
        if powered_by:
            self._add_finding(
                "Technology Disclosure via X-Powered-By", "low",
                f"The X-Powered-By header reveals backend technology: {powered_by}",
                evidence=f"X-Powered-By: {powered_by}",
                remediation="Remove the X-Powered-By header from server responses.",
                owasp="A05:2021 - Security Misconfiguration",
                tool="curl", cvss=2.0,
            )

    def _ssl_check(self):
        if not self.target_info.get("is_https"):
            self._add_finding(
                "No HTTPS / Unencrypted Communication", "medium",
                "The target does not use HTTPS. All traffic is sent in plaintext.",
                remediation="Enable HTTPS with a valid TLS certificate.",
                owasp="A02:2021 - Cryptographic Failures",
                tool="curl", cvss=5.3,
            )
            return

        if self.executor.is_available("sslscan"):
            hostname = self.target_info.get("hostname", "")
            port = self.target_info.get("port", 443)
            # Advanced sslscan: full certificate dump, probe legacy SSLv2/SSLv3 and all
            # TLS versions, and auto-negotiate STARTTLS for non-HTTPS TLS services.
            sslscan_args = [
                "--show-certificate", "--ssl2", "--ssl3", "--tls-all", "--starttls-auto",
                f"{hostname}:{port}",
            ]
            rc, stdout, _ = self.executor.run_tool("sslscan", sslscan_args, timeout=120)
            if rc == 0 and stdout:
                self.results.add_data("sslscan", stdout)

                if "SSLv3" in stdout and "Enabled" in stdout:
                    self._add_finding(
                        "SSLv3 Enabled (POODLE)", "high",
                        "SSLv3 is enabled, making the server vulnerable to the POODLE attack.",
                        evidence="SSLv3 enabled in sslscan output",
                        remediation="Disable SSLv3 on the server.",
                        owasp="A02:2021 - Cryptographic Failures",
                        tool="sslscan", cvss=7.5, cve="CVE-2014-3566",
                    )
                if "TLSv1.0" in stdout and "Enabled" in stdout.split("TLSv1.0")[0][-50:]:
                    self._add_finding(
                        "TLS 1.0 Enabled (Deprecated)", "medium",
                        "TLS 1.0 is enabled. This protocol version is deprecated and has known weaknesses.",
                        remediation="Disable TLS 1.0 and 1.1. Use TLS 1.2+ only.",
                        owasp="A02:2021 - Cryptographic Failures",
                        tool="sslscan", cvss=5.0,
                    )
                # Check for weak ciphers
                weak_ciphers = re.findall(r"Accepted\s+(SSLv|TLSv).*?(RC4|DES|NULL|EXPORT|MD5)", stdout)
                if weak_ciphers:
                    self._add_finding(
                        "Weak SSL/TLS Ciphers Detected", "medium",
                        "The server supports weak cipher suites.",
                        evidence=str(weak_ciphers[:5]),
                        remediation="Disable weak cipher suites and use strong ciphers only.",
                        owasp="A02:2021 - Cryptographic Failures",
                        tool="sslscan", cvss=5.0,
                    )

    def _waf_detection(self):
        if not self.executor.is_available("wafw00f"):
            return

        url = self.target_info.get("url", self.target)
        # Advanced wafw00f: -a finds ALL matching WAFs (not just the first),
        # -v adds verbose detection detail. "is behind" parsing preserved.
        rc, stdout, _ = self.executor.run_tool("wafw00f", ["-a", "-v", url], timeout=90)
        if rc == 0 and stdout:
            self.results.add_data("waf_info", stdout)
            if "is behind" in stdout.lower():
                waf_match = re.search(r"is behind (.+?)(?:\n|$)", stdout, re.IGNORECASE)
                waf_name = waf_match.group(1).strip() if waf_match else "Unknown WAF"
                self._add_finding(
                    f"WAF Detected: {waf_name}", "info",
                    f"A Web Application Firewall is protecting the target: {waf_name}",
                    evidence=stdout.strip(),
                    tool="wafw00f",
                )
            elif "no waf" in stdout.lower():
                self._add_finding(
                    "No WAF Detected", "info",
                    "No Web Application Firewall was detected protecting the target.",
                    tool="wafw00f",
                )

    def _email_harvest(self):
        hostname = self.target_info.get("hostname", "")
        if not hostname or self.target_info.get("is_ip"):
            return

        if not self.executor.is_available("theHarvester"):
            return

        rc, stdout, _ = self.executor.run_tool(
            "theHarvester", ["-d", hostname, "-b", "all", "-l", "100"], timeout=120
        )
        if rc == 0 and stdout:
            emails = re.findall(r'[\w.+-]+@[\w-]+\.[\w.-]+', stdout)
            emails = list(set(emails))
            if emails:
                self.results.add_data("emails", emails)
                self._add_finding(
                    f"Email Addresses Discovered ({len(emails)})", "info",
                    f"Found {len(emails)} email addresses associated with {hostname}.",
                    evidence="\n".join(emails[:20]),
                    tool="theHarvester", endpoint=hostname,
                )
