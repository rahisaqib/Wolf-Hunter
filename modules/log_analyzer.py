#!/usr/bin/env python3
"""
Wolf Hunter - Log & Event Analyzer Module
Error page analysis, debug mode detection, information leakage.
"""

import re
import requests
from datetime import datetime
from rich.console import Console
from rich.panel import Panel

console = Console()


class LogAnalyzer:
    """Analyze error responses and detect information leakage."""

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
        console.print(Panel("[bold cyan]📋 Running Log & Event Analysis[/]", border_style="cyan"))
        self._analyze_error_responses()
        self._detect_debug_mode()
        self._check_verbose_errors()
        self._check_security_monitoring()
        self._information_leakage_summary()
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ Log analysis complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="A09:2021 - Security Logging & Monitoring Failures", tool="Log Analyzer", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "LogAnalyzer", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url, "timestamp": datetime.now().isoformat(),
        })

    def _analyze_error_responses(self):
        error_triggers = [
            ("/does_not_exist_wh", "404 page"),
            ("/?id=' OR 1=1--", "SQL error"),
            ("/?<script>alert(1)</script>", "XSS error"),
            ("/%00", "null byte"),
            ("/?id=-1", "negative input"),
            ("/error", "error page"),
            ("/undefined", "undefined route"),
        ]
        for path, desc in error_triggers:
            try:
                resp = self.session.get(self.url + path, timeout=10)
                body = resp.text
                leaked_info = []
                patterns = [
                    (r"(?:\/[\w\-\.]+)+\.(?:py|php|rb|js|java|cs|go)", "File path"),
                    (r"line\s+\d+", "Line number"),
                    (r"(?:MySQL|PostgreSQL|SQLite|Oracle|MSSQL|MariaDB)\s*[\d\.]*", "Database type"),
                    (r"(?:PHP|Python|Ruby|Java|Node\.js|ASP\.NET)\s*[\d\.]*", "Language/framework version"),
                    (r"Stack\s*Trace|Traceback|at\s+\w+\.\w+\(", "Stack trace"),
                    (r"DEBUG\s*=\s*True|WP_DEBUG", "Debug mode"),
                ]
                for pattern, info_type in patterns:
                    matches = re.findall(pattern, body, re.IGNORECASE)
                    if matches:
                        leaked_info.append(f"{info_type}: {matches[0]}")

                if leaked_info:
                    self._add_finding(
                        f"Information Leakage in Error Response ({desc})", "medium",
                        f"Error page at {path} reveals internal information.",
                        evidence="\n".join(leaked_info),
                        remediation="Implement custom error pages. Disable verbose errors in production.",
                        owasp="A05:2021 - Security Misconfiguration", cvss=5.0,
                        endpoint=self.url + path,
                    )
                    break
            except Exception:
                continue

    def _detect_debug_mode(self):
        debug_indicators = [
            (f"{self.url}/?debug=1", "debug parameter"),
            (f"{self.url}/?XDEBUG_SESSION_START=1", "Xdebug"),
            (f"{self.url}/__debug__/", "Django debug"),
            (f"{self.url}/_debugbar", "Laravel debugbar"),
            (f"{self.url}/elmah.axd", "ELMAH error log"),
            (f"{self.url}/trace.axd", "ASP.NET tracing"),
            (f"{self.url}/telescope", "Laravel Telescope"),
        ]
        for url, desc in debug_indicators:
            try:
                resp = self.session.get(url, timeout=10)
                if resp.status_code == 200 and len(resp.text) > 100:
                    body = resp.text.lower()
                    if any(k in body for k in ["debug", "trace", "stack", "error", "django", "laravel", "settings"]):
                        self._add_finding(
                            f"Debug Mode / Debug Interface Exposed ({desc})", "high",
                            f"Debug interface accessible at {url}. May expose sensitive internal data.",
                            evidence=f"URL: {url}\nIndicator: {desc}",
                            remediation="Disable debug mode in production. Remove debug tools.",
                            owasp="A05:2021 - Security Misconfiguration", cvss=7.0,
                            endpoint=url,
                        )
            except Exception:
                continue

    def _check_verbose_errors(self):
        """Send malformed requests to trigger verbose errors."""
        try:
            # Send an oversized header
            resp = self.session.get(self.url, timeout=10,
                                     headers={"X-Test": "A" * 8000})
            if resp.status_code in (400, 413, 500):
                body = resp.text.lower()
                if any(k in body for k in ["stack", "trace", "error", "exception", "file", "line"]):
                    self._add_finding(
                        "Verbose Error on Malformed Request", "medium",
                        "Sending malformed headers triggers verbose error messages.",
                        evidence=f"Status: {resp.status_code}\nBody preview: {resp.text[:200]}",
                        remediation="Handle all error conditions gracefully with generic messages.",
                        owasp="A05:2021 - Security Misconfiguration", cvss=4.0,
                    )
        except Exception:
            pass

    def _check_security_monitoring(self):
        """Check for indicators of security monitoring."""
        monitoring_indicators = {
            "rate_limiting": False,
            "request_id": False,
            "waf": False,
        }
        try:
            resp = self.session.get(self.url, timeout=10)
            if "X-Request-ID" in resp.headers or "X-Correlation-ID" in resp.headers:
                monitoring_indicators["request_id"] = True
            if resp.headers.get("X-RateLimit-Remaining"):
                monitoring_indicators["rate_limiting"] = True

            waf_data = self.results.get_data("waf_info", "")
            if "is behind" in waf_data.lower() if isinstance(waf_data, str) else False:
                monitoring_indicators["waf"] = True

            missing = [k for k, v in monitoring_indicators.items() if not v]
            if len(missing) >= 2:
                self._add_finding(
                    "Limited Security Monitoring Detected", "medium",
                    f"The application lacks several security monitoring indicators: {', '.join(missing)}",
                    evidence=f"Missing: {missing}",
                    remediation="Implement request logging, rate limiting, and WAF for security monitoring.",
                    cvss=4.0,
                )
        except Exception:
            pass

    def _information_leakage_summary(self):
        """Summarize all information leakage found across modules."""
        all_findings = self.results.get_all_findings()
        leak_findings = [f for f in all_findings if "disclosure" in f.get("title", "").lower() or
                          "leakage" in f.get("title", "").lower() or
                          "exposed" in f.get("title", "").lower()]
        if len(leak_findings) >= 3:
            self._add_finding(
                f"Multiple Information Disclosure Issues ({len(leak_findings)})", "medium",
                f"Found {len(leak_findings)} information disclosure issues across the application.",
                evidence="\n".join([f"- {f['title']}" for f in leak_findings[:10]]),
                remediation="Review and remediate all information disclosure issues. Implement defense-in-depth.",
                cvss=5.5,
            )
