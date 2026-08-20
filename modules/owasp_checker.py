#!/usr/bin/env python3
"""
Wolf Hunter - OWASP Top 10 Checker Module
Maps all findings to OWASP Top 10 categories and generates coverage matrix.
"""

import requests
from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()


class OWASPChecker:
    """Map findings to OWASP Top 10 and test for uncovered categories."""

    def __init__(self, target, config, result_store, tool_executor):
        self.target = target
        self.config = config
        self.results = result_store
        self.executor = tool_executor
        self.findings = []
        self.target_info = config.get("target_info", {})
        self.url = self.target_info.get("url", target)
        self.session = requests.Session()
        self.session.verify = False
        self.session.headers.update({"User-Agent": "WolfHunter/1.0"})

    def run(self):
        console.print(Panel("[bold cyan]🏆 Running OWASP Top 10 Check[/]", border_style="cyan"))
        self._map_findings_to_owasp()
        self._check_a10_ssrf()
        self._generate_coverage_matrix()
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ OWASP check complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="", tool="OWASP Checker", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "OWASPChecker", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url, "timestamp": datetime.now().isoformat(),
        })

    def _map_findings_to_owasp(self):
        """Ensure all findings have OWASP mapping."""
        keyword_mapping = {
            "A01": ["access control", "authorization", "idor", "privilege", "path traversal", "directory traversal",
                     "open redirect", "force browsing"],
            "A02": ["crypto", "ssl", "tls", "certificate", "encryption", "hash", "plaintext", "https",
                     "weak cipher", "secret", "key exposure"],
            "A03": ["injection", "sqli", "sql injection", "xss", "cross-site scripting", "command injection",
                     "template injection", "crlf", "ldap injection", "xpath"],
            "A04": ["insecure design", "business logic", "race condition", "workflow bypass", "mass assignment"],
            "A05": ["misconfiguration", "security header", "cors", "directory listing", "default", "debug",
                     "server info", "verbose error", "cookie flag"],
            "A06": ["vulnerable component", "outdated", "cve-", "known vulnerability", "deprecated",
                     "old version", "unpatched"],
            "A07": ["authentication", "login", "credential", "brute force", "password", "session",
                     "default credential", "user enumeration"],
            "A08": ["integrity", "deserialization", "ci/cd", "unsigned", "tamper"],
            "A09": ["logging", "monitoring", "audit", "detection", "alerting", "siem"],
            "A10": ["ssrf", "server-side request", "metadata", "internal network", "cloud metadata"],
        }

        owasp_config = self.config.get("owasp", {})
        all_findings = self.results.get_all_findings()
        for finding in all_findings:
            if not finding.get("owasp_category"):
                text = (finding.get("title", "") + " " + finding.get("description", "")).lower()
                for cat_id, keywords in keyword_mapping.items():
                    if any(kw in text for kw in keywords):
                        cat_info = owasp_config.get(cat_id, {})
                        finding["owasp_category"] = f"{cat_id}:2021 - {cat_info.get('name', cat_id)}"
                        break

    def _check_a10_ssrf(self):
        """Test for Server-Side Request Forgery."""
        ssrf_params = ["url", "uri", "path", "file", "page", "src", "href", "redirect",
                        "dest", "load", "fetch", "proxy", "callback", "target", "link"]
        internal_urls = [
            "http://127.0.0.1:80", "http://localhost:22",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]", "http://0.0.0.0",
        ]
        for param in ssrf_params:
            for internal_url in internal_urls[:2]:
                try:
                    test_url = f"{self.url}?{param}={internal_url}"
                    resp = self.session.get(test_url, timeout=10)
                    if resp.status_code == 200:
                        body = resp.text.lower()
                        if any(indicator in body for indicator in [
                            "root:", "openssh", "ami-id", "instance-id",
                            "connection refused", "127.0.0.1", "localhost"
                        ]):
                            self._add_finding(
                                f"SSRF via '{param}' Parameter", "critical",
                                f"Server-Side Request Forgery detected. The server makes requests to internal resources.",
                                evidence=f"Parameter: {param}\nInternal URL: {internal_url}\nResponse indicates server-side request was made.",
                                remediation="Validate and sanitize all URL parameters. Whitelist allowed domains. Block internal IPs.",
                                owasp="A10:2021 - Server-Side Request Forgery (SSRF)",
                                cvss=9.0, endpoint=test_url,
                            )
                            return
                except Exception:
                    continue

    def _generate_coverage_matrix(self):
        """Generate and display OWASP Top 10 coverage matrix."""
        owasp_config = self.config.get("owasp", {})
        all_findings = self.results.get_all_findings()

        table = Table(title="🏆 OWASP Top 10 Coverage Matrix", show_lines=True, border_style="green")
        table.add_column("Category", style="bold cyan", min_width=15)
        table.add_column("Name", min_width=35)
        table.add_column("Tested", justify="center", min_width=8)
        table.add_column("Findings", justify="center", min_width=8)
        table.add_column("Max Severity", justify="center", min_width=12)

        coverage = {}
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        severity_colors = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "blue", "info": "dim"}

        for cat_id in ["A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"]:
            cat_info = owasp_config.get(cat_id, {"name": cat_id})
            matching = [f for f in all_findings if f.get("owasp_category", "").startswith(cat_id)]
            count = len(matching)
            max_sev = "—"
            if matching:
                severities = [f.get("severity", "info") for f in matching]
                max_sev = min(severities, key=lambda s: severity_order.get(s, 5))

            tested = "✓" if count > 0 else "○"
            tested_color = "green" if count > 0 else "dim"
            sev_display = f"[{severity_colors.get(max_sev, 'white')}]{max_sev.upper()}[/]" if max_sev != "—" else "—"

            table.add_row(
                cat_id, cat_info.get("name", ""),
                f"[{tested_color}]{tested}[/]", str(count), sev_display,
            )
            coverage[cat_id] = {"findings": count, "max_severity": max_sev}

        self.results.add_data("owasp_coverage", coverage)
        console.print(table)
