#!/usr/bin/env python3
"""
Wolf Hunter - SAST Analyzer Module
Static analysis of HTML/JS source for hardcoded secrets, dangerous patterns.
"""

import re
import requests
from datetime import datetime
from bs4 import BeautifulSoup
from rich.console import Console
from rich.panel import Panel

console = Console()

SECRET_PATTERNS = [
    (r'(?i)(api[_-]?key|apikey)\s*[:=]\s*["\']([A-Za-z0-9_\-]{16,})["\']', "API Key"),
    (r'(?i)(secret|token|password|passwd|pwd)\s*[:=]\s*["\']([^"\']{6,})["\']', "Hardcoded Secret"),
    (r'(?i)(aws_access_key_id|aws_secret)\s*[:=]\s*["\']([A-Za-z0-9/+=]{16,})["\']', "AWS Key"),
    (r'(?i)(firebase|supabase|stripe)[a-z_]*\s*[:=]\s*["\']([A-Za-z0-9_\-]{16,})["\']', "Service Key"),
    (r'(?i)Bearer\s+[A-Za-z0-9\-._~+/]+=*', "Bearer Token"),
    (r'(?i)(mysql|postgres|mongodb|redis)://[^\s<"\']+', "Database Connection String"),
    (r'\b(?:\d{1,3}\.){3}\d{1,3}\b', "Internal IP Address"),
]

DANGEROUS_JS = [
    (r'\beval\s*\(', "eval() usage — potential code injection"),
    (r'document\.write\s*\(', "document.write() — potential DOM-based XSS"),
    (r'\.innerHTML\s*=', "innerHTML assignment — potential DOM-based XSS"),
    (r'setTimeout\s*\(\s*["\']', "setTimeout with string — potential code injection"),
    (r'setInterval\s*\(\s*["\']', "setInterval with string — potential code injection"),
    (r'document\.cookie', "Direct cookie access — potential session theft"),
    (r'window\.location\s*=', "location assignment — potential open redirect"),
    (r'\.outerHTML\s*=', "outerHTML assignment — potential XSS"),
]


class SASTAnalyzer:
    """Static Application Security Testing on HTML/JS source code."""

    def __init__(self, target, config, result_store, tool_executor):
        self.target = target
        self.config = config
        self.results = result_store
        self.executor = tool_executor
        self.findings = []
        self.target_info = config.get("target_info", {})
        self.url = self.target_info.get("url", target)

    def run(self):
        console.print(Panel("[bold cyan]📝 Running Static Analysis (SAST)[/]", border_style="cyan"))
        try:
            resp = requests.get(self.url, timeout=15, verify=False,
                                headers={"User-Agent": "WolfHunter/1.0"})
            html = resp.text
            self._analyze_html_source(html)
            self._check_hidden_fields(html)
            self._check_comments(html)
            self._analyze_js_files(html)
        except Exception as e:
            console.print(f"  [yellow]⚠ SAST error: {e}[/]")
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ SAST complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="", tool="", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool or "SAST", "module": "SASTAnalyzer", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url, "timestamp": datetime.now().isoformat(),
        })

    def _analyze_html_source(self, html):
        for pattern, name in SECRET_PATTERNS:
            matches = re.findall(pattern, html)
            if matches:
                evidence = str(matches[:3])
                # Filter out false positives (common dummy values)
                if not any(fp in evidence.lower() for fp in ["example", "your_", "xxx", "placeholder", "changeme"]):
                    self._add_finding(
                        f"Potential {name} in Source Code", "high",
                        f"Found potential {name} hardcoded in the page source.",
                        evidence=evidence[:200],
                        remediation="Remove hardcoded secrets. Use environment variables or a secrets manager.",
                        owasp="A02:2021 - Cryptographic Failures", cvss=7.0,
                    )

    def _check_hidden_fields(self, html):
        soup = BeautifulSoup(html, "html.parser")
        hidden_fields = soup.find_all("input", {"type": "hidden"})
        sensitive = []
        for field in hidden_fields:
            name = (field.get("name", "") or "").lower()
            value = field.get("value", "") or ""
            if any(k in name for k in ["token", "key", "secret", "password", "hash", "admin", "role", "price"]):
                sensitive.append(f"  {name} = {value[:50]}")
        if sensitive:
            self._add_finding(
                f"Sensitive Hidden Form Fields ({len(sensitive)})", "medium",
                "Hidden form fields contain potentially sensitive data that can be modified by attackers.",
                evidence="\n".join(sensitive[:10]),
                remediation="Validate all hidden field values server-side. Do not trust client-supplied hidden fields.",
                owasp="A04:2021 - Insecure Design", cvss=5.0,
            )

    def _check_comments(self, html):
        comments = re.findall(r'<!--(.*?)-->', html, re.DOTALL)
        sensitive_comments = []
        for c in comments:
            cl = c.lower()
            if any(k in cl for k in ["password", "todo", "fixme", "hack", "bug", "secret", "admin", "sql", "debug",
                                      "test", "credential", "key", "token", "remove"]):
                sensitive_comments.append(c.strip()[:100])
        if sensitive_comments:
            self._add_finding(
                f"Sensitive Information in HTML Comments ({len(sensitive_comments)})", "low",
                "HTML comments contain potentially sensitive information or development notes.",
                evidence="\n".join(sensitive_comments[:5]),
                remediation="Remove all development comments from production code.",
                owasp="A05:2021 - Security Misconfiguration", cvss=3.0,
            )

    def _analyze_js_files(self, html):
        soup = BeautifulSoup(html, "html.parser")
        scripts = soup.find_all("script")
        js_urls = []
        inline_js = []

        for script in scripts:
            src = script.get("src")
            if src:
                if src.startswith("//"):
                    src = "https:" + src
                elif src.startswith("/"):
                    src = self.url + src
                elif not src.startswith("http"):
                    src = self.url + "/" + src
                js_urls.append(src)
            elif script.string:
                inline_js.append(script.string)

        # Analyze inline JS
        all_js = "\n".join(inline_js)
        self._check_dangerous_js(all_js, "inline script")

        # Fetch and analyze external JS (limit to 10 files)
        for js_url in js_urls[:10]:
            try:
                resp = requests.get(js_url, timeout=10, verify=False,
                                    headers={"User-Agent": "WolfHunter/1.0"})
                if resp.status_code == 200:
                    self._check_dangerous_js(resp.text, js_url)
                    # Also check for secrets in JS files
                    for pattern, name in SECRET_PATTERNS[:4]:
                        matches = re.findall(pattern, resp.text)
                        if matches:
                            evidence = str(matches[:2])
                            if not any(fp in evidence.lower() for fp in ["example", "your_", "xxx", "placeholder"]):
                                self._add_finding(
                                    f"Potential {name} in JavaScript File", "high",
                                    f"Found potential {name} in {js_url}",
                                    evidence=evidence[:200],
                                    remediation="Remove hardcoded secrets from JavaScript files.",
                                    owasp="A02:2021 - Cryptographic Failures",
                                    endpoint=js_url, cvss=7.0,
                                )
            except Exception:
                continue

    def _check_dangerous_js(self, js_code, source):
        for pattern, desc in DANGEROUS_JS:
            matches = re.findall(pattern, js_code)
            if matches:
                self._add_finding(
                    f"Dangerous JavaScript Pattern: {desc.split('—')[0].strip()}", "medium",
                    f"{desc} found in {source}. This pattern can lead to XSS or code injection.",
                    evidence=f"Pattern: {pattern}\nSource: {source}\nOccurrences: {len(matches)}",
                    remediation="Use safe alternatives: textContent instead of innerHTML, avoid eval().",
                    owasp="A03:2021 - Injection", cvss=5.0,
                )
