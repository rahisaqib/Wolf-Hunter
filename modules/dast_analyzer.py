#!/usr/bin/env python3
"""
Wolf Hunter - DAST Analyzer Module
Dynamic testing: HTTP methods, error handling, CORS, clickjacking, open redirect, session security.
"""

import re
import requests
from datetime import datetime
from urllib.parse import urljoin, urlparse, urlencode
from rich.console import Console
from rich.panel import Panel

console = Console()


class DASTAnalyzer:
    """Dynamic Application Security Testing through active probing."""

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
        self.session.headers.update({"User-Agent": "WolfHunter/1.0 SecurityScanner"})

    def run(self):
        console.print(Panel("[bold cyan]⚡ Running Dynamic Analysis (DAST)[/]", border_style="cyan"))
        self._test_http_methods()
        self._test_error_handling()
        self._test_clickjacking()
        self._test_cors()
        self._test_open_redirect()
        self._test_crlf_injection()
        self._test_host_header_injection()
        self._test_session_security()
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ DAST complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="", tool="DAST", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "DASTAnalyzer", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url, "timestamp": datetime.now().isoformat(),
        })

    def _test_http_methods(self):
        dangerous_methods = ["PUT", "DELETE", "TRACE", "CONNECT"]
        try:
            resp = self.session.options(self.url, timeout=10)
            allow = resp.headers.get("Allow", "")
            if allow:
                for method in dangerous_methods:
                    if method in allow.upper():
                        self._add_finding(
                            f"Dangerous HTTP Method Allowed: {method}", "medium",
                            f"The server allows the {method} HTTP method, which could be exploited.",
                            evidence=f"Allow header: {allow}",
                            remediation=f"Disable the {method} method on the web server unless specifically required.",
                            owasp="A05:2021 - Security Misconfiguration", cvss=5.0,
                        )
            # Test TRACE specifically
            try:
                resp = self.session.request("TRACE", self.url, timeout=10)
                if resp.status_code == 200 and "TRACE" in resp.text.upper():
                    self._add_finding(
                        "TRACE Method Enabled (XST Risk)", "medium",
                        "The TRACE method is enabled, which can be used for Cross-Site Tracing (XST) attacks.",
                        evidence=f"Status: {resp.status_code}",
                        remediation="Disable the TRACE method on the web server.",
                        owasp="A05:2021 - Security Misconfiguration", cvss=5.0,
                    )
            except Exception:
                pass
        except Exception:
            pass

    def _test_error_handling(self):
        error_pages = [
            "/nonexistent_page_" + "abc123",
            "/../../../../etc/passwd",
            "/%00", "/index.php?id='",
            "/test.aspx?q=<script>", "/?debug=1",
        ]
        for path in error_pages:
            try:
                test_url = self.url + path
                resp = self.session.get(test_url, timeout=10, allow_redirects=False)
                body = resp.text.lower()
                if any(indicator in body for indicator in [
                    "stack trace", "traceback", "exception", "syntax error",
                    "fatal error", "warning:", "debug", "at line", "file \"",
                    "mysql_", "pg_query", "ora-", "microsoft ole db",
                ]):
                    self._add_finding(
                        "Verbose Error Messages / Stack Traces", "medium",
                        f"Detailed error information exposed at {path}. This reveals internal implementation details.",
                        evidence=resp.text[:300],
                        remediation="Implement custom error pages. Disable debug mode in production.",
                        owasp="A05:2021 - Security Misconfiguration", cvss=5.0,
                        endpoint=test_url,
                    )
                    break
            except Exception:
                continue

    def _test_clickjacking(self):
        try:
            resp = self.session.get(self.url, timeout=10)
            xfo = resp.headers.get("X-Frame-Options", "").upper()
            csp = resp.headers.get("Content-Security-Policy", "")
            if not xfo and "frame-ancestors" not in csp.lower():
                self._add_finding(
                    "Clickjacking Protection Missing", "medium",
                    "No X-Frame-Options or CSP frame-ancestors directive found. The site can be embedded in iframes.",
                    evidence="Missing: X-Frame-Options and CSP frame-ancestors",
                    remediation="Set X-Frame-Options: DENY or SAMEORIGIN. Add frame-ancestors 'self' to CSP.",
                    owasp="A05:2021 - Security Misconfiguration", cvss=4.5,
                )
        except Exception:
            pass

    def _test_cors(self):
        test_origins = [
            "https://evil.com",
            "null",
            self.url.replace("://", "://evil."),
        ]
        for origin in test_origins:
            try:
                resp = self.session.get(self.url, timeout=10,
                                        headers={"Origin": origin})
                acao = resp.headers.get("Access-Control-Allow-Origin", "")
                acac = resp.headers.get("Access-Control-Allow-Credentials", "")
                if acao == "*":
                    self._add_finding(
                        "CORS: Wildcard Origin Allowed", "medium",
                        "The server allows any origin via Access-Control-Allow-Origin: *",
                        evidence=f"ACAO: {acao}",
                        remediation="Restrict CORS to specific trusted origins.",
                        owasp="A05:2021 - Security Misconfiguration", cvss=5.5,
                    )
                    break
                elif acao == origin and origin != "null":
                    severity = "high" if acac.lower() == "true" else "medium"
                    self._add_finding(
                        "CORS: Origin Reflection Vulnerability", severity,
                        f"The server reflects arbitrary origins in ACAO header. Credentials allowed: {acac}",
                        evidence=f"Origin sent: {origin}\nACAO: {acao}\nACAC: {acac}",
                        remediation="Validate Origin header against a whitelist of allowed domains.",
                        owasp="A05:2021 - Security Misconfiguration",
                        cvss=7.0 if acac.lower() == "true" else 5.5,
                    )
                    break
                elif acao == "null":
                    self._add_finding(
                        "CORS: Null Origin Allowed", "medium",
                        "The server allows 'null' as an origin, which can be exploited via sandboxed iframes.",
                        evidence=f"ACAO: null", remediation="Do not allow null origin in CORS policy.",
                        owasp="A05:2021 - Security Misconfiguration", cvss=5.0,
                    )
                    break
            except Exception:
                continue

    def _test_open_redirect(self):
        redirect_params = ["url", "redirect", "next", "return", "rurl", "dest", "destination", "redir",
                           "redirect_uri", "redirect_url", "return_to", "returnUrl", "go", "goto", "out", "view",
                           "checkout_url", "continue", "return_path"]
        evil_url = "https://evil.com"
        for param in redirect_params:
            try:
                test_url = f"{self.url}?{param}={evil_url}"
                resp = self.session.get(test_url, timeout=10, allow_redirects=False)
                if resp.status_code in (301, 302, 303, 307, 308):
                    location = resp.headers.get("Location", "")
                    if evil_url in location or "evil.com" in location:
                        self._add_finding(
                            f"Open Redirect via '{param}' Parameter", "medium",
                            f"The application redirects to an attacker-controlled URL via the '{param}' parameter.",
                            evidence=f"URL: {test_url}\nRedirects to: {location}",
                            remediation="Validate redirect URLs against a whitelist. Do not redirect to external domains.",
                            owasp="A01:2021 - Broken Access Control", cvss=5.0,
                            endpoint=test_url,
                        )
                        break
            except Exception:
                continue

    def _test_crlf_injection(self):
        payloads = [
            "%0d%0aSet-Cookie:WolfHunter=injected",
            "%0aX-Injected:WolfHunter",
            "\r\nX-Injected: WolfHunter",
        ]
        for payload in payloads:
            try:
                test_url = f"{self.url}/{payload}"
                resp = self.session.get(test_url, timeout=10, allow_redirects=False)
                if "wolfhunter" in str(resp.headers).lower() or "x-injected" in str(resp.headers).lower():
                    self._add_finding(
                        "CRLF Injection / HTTP Response Splitting", "high",
                        "The server is vulnerable to CRLF injection, allowing HTTP header injection.",
                        evidence=f"Injected header found in response",
                        remediation="Sanitize user input. Strip CR/LF characters from all input used in headers.",
                        owasp="A03:2021 - Injection", cvss=6.5,
                    )
                    break
            except Exception:
                continue

    def _test_host_header_injection(self):
        try:
            resp = self.session.get(self.url, timeout=10, headers={"Host": "evil.com"})
            if "evil.com" in resp.text:
                self._add_finding(
                    "Host Header Injection", "medium",
                    "The server reflects the Host header in the response body. This can enable password reset poisoning.",
                    evidence="Host: evil.com reflected in response",
                    remediation="Validate the Host header against expected values. Use a whitelist of allowed hosts.",
                    owasp="A05:2021 - Security Misconfiguration", cvss=5.5,
                )
        except Exception:
            pass

    def _test_session_security(self):
        try:
            resp = self.session.get(self.url, timeout=10)
            cookies = resp.cookies
            for cookie in cookies:
                issues = []
                if not cookie.secure and self.target_info.get("is_https"):
                    issues.append("Missing Secure flag")
                if not cookie.has_nonstandard_attr("HttpOnly") and "httponly" not in str(cookie).lower():
                    issues.append("Missing HttpOnly flag")
                samesite = cookie.get_nonstandard_attr("SameSite") if hasattr(cookie, 'get_nonstandard_attr') else None
                if not samesite:
                    issues.append("Missing SameSite attribute")
                if issues:
                    self._add_finding(
                        f"Insecure Cookie: {cookie.name}", "medium" if "Secure" in str(issues) else "low",
                        f"Cookie '{cookie.name}' is missing security attributes: {', '.join(issues)}",
                        evidence=f"Cookie: {cookie.name}\nIssues: {', '.join(issues)}",
                        remediation="Set Secure, HttpOnly, and SameSite=Strict/Lax flags on all cookies.",
                        owasp="A05:2021 - Security Misconfiguration", cvss=4.0,
                    )
        except Exception:
            pass
