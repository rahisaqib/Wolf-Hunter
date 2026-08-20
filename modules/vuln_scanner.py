#!/usr/bin/env python3
"""
Wolf Hunter - Vulnerability Scanner Module
Automated scanning with nikto, nuclei, nmap scripts, and searchsploit.
"""

import re
import json
from datetime import datetime
from rich.console import Console
from rich.panel import Panel

console = Console()


class VulnScanner:
    """Automated vulnerability scanning with multiple tools."""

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
        console.print(Panel("[bold cyan]🛡️  Running Vulnerability Scanner[/]", border_style="cyan"))
        self._nikto_scan()
        self._nuclei_scan()
        if self.ip:
            self._nmap_vuln_scripts()
        self._searchsploit_check()
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ Vulnerability scan complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="", tool="", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "VulnScanner", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint, "timestamp": datetime.now().isoformat(),
        })

    def _nikto_scan(self):
        if not self.executor.is_available("nikto"):
            return
        mode = self.config.get("scan_mode", "standard")
        # Advanced nikto: full tuning (all test categories), verbose display of
        # request/response context, and deep evasion in deep mode.
        args = ["-h", self.url, "-nointeractive", "-C", "all",
                "-Tuning", "all", "-Display", "1234EP"]
        if mode == "quick":
            args.extend(["-maxtime", "120s"])
        elif mode == "deep":
            # -evasion 1234 applies multiple IDS-evasion encoding techniques.
            args.extend(["-evasion", "1234"])
        timeout = {"quick": 150, "standard": 600, "deep": 1800}.get(mode, 600)

        rc, stdout, _ = self.executor.run_tool("nikto", args, timeout=timeout)
        if rc in (0, None) and stdout:
            self.results.add_data("nikto_output", stdout)
            self._parse_nikto(stdout)

    def _parse_nikto(self, output):
        osvdb_pattern = re.compile(r"\+\s+(?:OSVDB-\d+:\s+)?(.+)")
        for line in output.splitlines():
            line = line.strip()
            if not line.startswith("+") or "Target IP" in line or "Target Hostname" in line:
                continue
            if "Start Time" in line or "End Time" in line or "host(s) tested" in line:
                continue

            match = osvdb_pattern.match(line)
            if match:
                desc = match.group(1).strip()
                if len(desc) < 10:
                    continue
                severity = "info"
                owasp = ""
                cvss = 2.0
                if any(w in desc.lower() for w in ["sql injection", "sqli"]):
                    severity, owasp, cvss = "critical", "A03:2021 - Injection", 9.0
                elif any(w in desc.lower() for w in ["xss", "cross-site scripting"]):
                    severity, owasp, cvss = "high", "A03:2021 - Injection", 6.5
                elif any(w in desc.lower() for w in ["rce", "remote code", "command injection"]):
                    severity, owasp, cvss = "critical", "A03:2021 - Injection", 9.8
                elif any(w in desc.lower() for w in ["directory listing", "indexing"]):
                    severity, owasp, cvss = "medium", "A05:2021 - Security Misconfiguration", 5.0
                elif any(w in desc.lower() for w in ["phpmyadmin", "phpinfo", "debug"]):
                    severity, owasp, cvss = "medium", "A05:2021 - Security Misconfiguration", 5.5
                elif any(w in desc.lower() for w in ["outdated", "old version", "vulnerable"]):
                    severity, owasp, cvss = "medium", "A06:2021 - Vulnerable & Outdated Components", 5.0
                elif any(w in desc.lower() for w in ["header", "x-frame", "csp", "hsts"]):
                    severity, owasp, cvss = "low", "A05:2021 - Security Misconfiguration", 3.0

                cve_match = re.search(r"(CVE-\d{4}-\d+)", desc)
                cve_id = cve_match.group(1) if cve_match else ""

                self._add_finding(
                    f"Nikto: {desc[:80]}", severity, desc,
                    evidence=line, owasp=owasp, tool="nikto",
                    endpoint=self.url, cvss=cvss, cve=cve_id,
                )

    def _nuclei_scan(self):
        if not self.executor.is_available("nuclei"):
            return
        mode = self.config.get("scan_mode", "standard")
        # Keep -silent -jsonl (parser-critical). Add full template execution with
        # follow-redirects, tuned concurrency/rate-limit, and resilient timeouts.
        args = ["-u", self.url, "-silent", "-jsonl",
                "-fr", "-rl", "150", "-c", "50", "-timeout", "10", "-retries", "2"]
        if mode == "quick":
            args.extend(["-severity", "critical,high"])
        elif mode == "standard":
            args.extend(["-severity", "critical,high,medium"])
        else:
            # Deep: run the full template set across all severities.
            args.extend(["-severity", "critical,high,medium,low,info"])

        timeout = {"quick": 180, "standard": 900, "deep": 2400}.get(mode, 900)
        rc, stdout, _ = self.executor.run_tool("nuclei", args, timeout=timeout)
        if rc in (0, None) and stdout:
            for line in stdout.strip().splitlines():
                try:
                    result = json.loads(line)
                    name = result.get("info", {}).get("name", "Unknown")
                    sev = result.get("info", {}).get("severity", "info").lower()
                    desc = result.get("info", {}).get("description", name)
                    matched = result.get("matched-at", "")
                    cve_list = result.get("info", {}).get("classification", {}).get("cve-id", [])
                    cve_id = cve_list[0] if cve_list else ""
                    cvss_score = result.get("info", {}).get("classification", {}).get("cvss-score", 0)

                    owasp = ""
                    tags = result.get("info", {}).get("tags", [])
                    if "sqli" in tags or "injection" in tags:
                        owasp = "A03:2021 - Injection"
                    elif "xss" in tags:
                        owasp = "A03:2021 - Injection"
                    elif "misconfig" in tags:
                        owasp = "A05:2021 - Security Misconfiguration"
                    elif "cve" in tags:
                        owasp = "A06:2021 - Vulnerable & Outdated Components"

                    self._add_finding(
                        f"Nuclei: {name}", sev, desc if desc else name,
                        evidence=f"Matched at: {matched}",
                        owasp=owasp, tool="nuclei", endpoint=matched,
                        cvss=float(cvss_score) if cvss_score else 0.0,
                        cve=cve_id,
                    )
                except (json.JSONDecodeError, KeyError):
                    continue

    def _nmap_vuln_scripts(self):
        if not self.executor.is_available("nmap"):
            return
        rc, stdout, _ = self.executor.run_tool(
            "nmap", ["--script", "vuln", "-Pn", self.ip], timeout=300
        )
        if rc in (0, None) and stdout:
            self.results.add_data("nmap_vuln", stdout)
            # Parse for VULNERABLE entries
            current_vuln = None
            for line in stdout.splitlines():
                if "VULNERABLE:" in line:
                    current_vuln = line.strip()
                elif current_vuln and "CVE-" in line:
                    cve = re.search(r"(CVE-\d{4}-\d+)", line)
                    if cve:
                        self._add_finding(
                            f"Nmap Vuln Script: {current_vuln}", "high",
                            f"Nmap vulnerability script detected: {current_vuln}",
                            evidence=line, tool="nmap", endpoint=self.ip,
                            cve=cve.group(1), cvss=7.0,
                            owasp="A06:2021 - Vulnerable & Outdated Components",
                        )
                    current_vuln = None

    def _searchsploit_check(self):
        if not self.executor.is_available("searchsploit"):
            return
        services = self.results.get_data("open_ports", [])
        techs = self.target_info.get("technologies", [])
        server = self.target_info.get("server", "")

        search_terms = set()
        for svc in services:
            ver = svc.get("version", "")
            svc_name = svc.get("service", "")
            if ver and svc_name:
                search_terms.add(f"{svc_name} {ver.split()[0]}")
        for tech in techs:
            if " " in tech:
                search_terms.add(tech)
        if server:
            search_terms.add(server.split("/")[0] if "/" in server else server)

        exploits_found = []
        for term in list(search_terms)[:10]:
            rc, stdout, _ = self.executor.run_tool("searchsploit", [term, "--disable-colour"], timeout=30)
            if rc == 0 and stdout and "Exploit Title" in stdout:
                lines = [l for l in stdout.splitlines() if "|" in l and "Exploit Title" not in l and "---" not in l]
                for l in lines[:3]:
                    exploits_found.append(f"{term}: {l.strip()}")

        if exploits_found:
            self.results.add_data("searchsploit", exploits_found)
            self._add_finding(
                f"Known Exploits Found ({len(exploits_found)})", "high",
                "SearchSploit found known exploits matching detected services/technologies.",
                evidence="\n".join(exploits_found[:15]),
                remediation="Update all affected services and software to the latest patched versions.",
                owasp="A06:2021 - Vulnerable & Outdated Components",
                tool="searchsploit", cvss=7.5,
            )
