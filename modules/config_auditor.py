#!/usr/bin/env python3
"""
Wolf Hunter - Configuration Auditor Module
Security headers, SSL/TLS, cookies, directory listing, default files, CORS.
"""

import re
import requests
from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()

SECURITY_HEADERS = {
    "Strict-Transport-Security":   ("HSTS",               "medium", "Add Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    "Content-Security-Policy":     ("CSP",                 "medium", "Implement a strict Content-Security-Policy header"),
    "X-Content-Type-Options":      ("XCTO",                "low",    "Add X-Content-Type-Options: nosniff"),
    "X-Frame-Options":             ("X-Frame-Options",     "medium", "Add X-Frame-Options: DENY or SAMEORIGIN"),
    "Referrer-Policy":             ("Referrer-Policy",     "low",    "Add Referrer-Policy: strict-origin-when-cross-origin"),
    "Permissions-Policy":          ("Permissions-Policy",  "low",    "Add Permissions-Policy header to restrict browser features"),
    "X-XSS-Protection":           ("X-XSS-Protection",    "info",   "Note: X-XSS-Protection is deprecated in modern browsers"),
}

SENSITIVE_FILES = [
    (".env", "critical", "Environment file with secrets"),
    (".git/HEAD", "critical", "Git repository exposed"),
    (".git/config", "critical", "Git configuration exposed"),
    (".svn/entries", "high", "SVN repository exposed"),
    (".htaccess", "medium", "Apache config exposed"),
    (".htpasswd", "critical", "Password file exposed"),
    ("web.config", "high", "IIS configuration exposed"),
    ("phpinfo.php", "medium", "PHP info page exposed"),
    ("info.php", "medium", "PHP info page exposed"),
    ("server-status", "medium", "Apache server status exposed"),
    ("server-info", "medium", "Apache server info exposed"),
    (".DS_Store", "low", "macOS directory metadata exposed"),
    ("crossdomain.xml", "low", "Flash cross-domain policy"),
    ("wp-config.php.bak", "critical", "WordPress config backup"),
    ("database.sql", "critical", "Database dump exposed"),
    (".bash_history", "high", "Shell history exposed"),
    ("id_rsa", "critical", "SSH private key exposed"),
    ("debug.log", "medium", "Debug log exposed"),
    ("error.log", "medium", "Error log exposed"),
    ("access.log", "low", "Access log exposed"),
]


class ConfigAuditor:
    """Security configuration auditing — headers, SSL, cookies, files."""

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
        console.print(Panel("[bold cyan]⚙️  Running Configuration Audit[/]", border_style="cyan"))
        self._check_security_headers()
        self._check_ssl_tls()
        self._check_cookie_security()
        self._check_directory_listing()
        self._check_default_files()
        self._check_server_info()
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ Config audit complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="A05:2021 - Security Misconfiguration", tool="Config Auditor", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "ConfigAuditor", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url, "timestamp": datetime.now().isoformat(),
        })

    def _check_security_headers(self):
        try:
            resp = self.session.get(self.url, timeout=10)
            headers = resp.headers
            table = Table(title="Security Headers Check", show_lines=False, border_style="cyan")
            table.add_column("Header", style="cyan", min_width=30)
            table.add_column("Status", justify="center")
            table.add_column("Value", style="dim", max_width=50)

            for header, (short_name, severity, remediation) in SECURITY_HEADERS.items():
                value = headers.get(header, "")
                if value:
                    table.add_row(header, "[green]✓ Present[/]", value[:50])
                else:
                    table.add_row(header, "[red]✗ Missing[/]", "—")
                    self._add_finding(
                        f"Missing Security Header: {header}", severity,
                        f"The {header} header is not set on the response.",
                        remediation=remediation,
                        cvss={"critical": 8.0, "high": 6.0, "medium": 4.0, "low": 2.0, "info": 1.0}.get(severity, 3.0),
                    )

            # Check CSP weaknesses
            csp = headers.get("Content-Security-Policy", "")
            if csp:
                if "'unsafe-inline'" in csp:
                    self._add_finding(
                        "CSP Contains unsafe-inline", "medium",
                        "Content-Security-Policy contains 'unsafe-inline', weakening XSS protection.",
                        evidence=f"CSP: {csp}", remediation="Remove 'unsafe-inline'. Use nonces or hashes.", cvss=5.0,
                    )
                if "'unsafe-eval'" in csp:
                    self._add_finding(
                        "CSP Contains unsafe-eval", "medium",
                        "Content-Security-Policy contains 'unsafe-eval', allowing eval() execution.",
                        evidence=f"CSP: {csp}", remediation="Remove 'unsafe-eval'. Refactor code to avoid eval().", cvss=5.0,
                    )
            console.print(table)
        except Exception as e:
            console.print(f"  [yellow]⚠ Error checking headers: {e}[/]")

    def _check_ssl_tls(self):
        if not self.target_info.get("is_https"):
            return
        if self.executor.is_available("sslyze"):
            hostname = self.target_info.get("hostname", "")
            port = self.target_info.get("port", 443)
            target_str = f"{hostname}:{port}"
            mode = self.config.get("scan_mode", "standard")
            # quick keeps the --regular shortcut; standard/deep run the full explicit
            # probe set so every protocol, cert and vulnerability check executes.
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
                    vulns = re.findall(r"(\w+)\s*VULNERABLE", stdout)
                    for v in vulns:
                        self._add_finding(
                            f"SSL/TLS Vulnerability: {v}", "high",
                            f"sslyze detected SSL/TLS vulnerability: {v}",
                            evidence=f"Vulnerability: {v}", tool="sslyze",
                            remediation="Update TLS configuration. Disable vulnerable protocols.",
                            owasp="A02:2021 - Cryptographic Failures", cvss=7.0,
                        )

    def _check_cookie_security(self):
        try:
            resp = self.session.get(self.url, timeout=10)
            for cookie in resp.cookies:
                issues = []
                if self.target_info.get("is_https") and not cookie.secure:
                    issues.append("Missing Secure flag")
                cookie_str = str(resp.headers.get("Set-Cookie", "")).lower()
                if cookie.name.lower() in cookie_str:
                    if "httponly" not in cookie_str.split(cookie.name.lower())[1].split(",")[0].lower():
                        issues.append("Missing HttpOnly flag")
                    if "samesite" not in cookie_str.split(cookie.name.lower())[1].split(",")[0].lower():
                        issues.append("Missing SameSite attribute")
                if issues:
                    self._add_finding(
                        f"Insecure Cookie Configuration: {cookie.name}",
                        "medium" if "Secure" in str(issues) else "low",
                        f"Cookie '{cookie.name}' has security issues: {', '.join(issues)}",
                        evidence=f"Cookie: {cookie.name}\nIssues: {', '.join(issues)}",
                        remediation="Set Secure, HttpOnly, SameSite=Strict on all sensitive cookies.",
                        cvss=4.0,
                    )
        except Exception:
            pass

    def _check_directory_listing(self):
        dirs_to_check = ["/", "/images/", "/css/", "/js/", "/uploads/", "/assets/",
                          "/static/", "/media/", "/files/", "/backup/", "/tmp/"]
        endpoints = self.results.get_data("endpoints", {})
        dirs_to_check.extend(endpoints.get("directories", [])[:10])

        for d in dirs_to_check:
            try:
                resp = self.session.get(self.url + d, timeout=10)
                if resp.status_code == 200:
                    body = resp.text.lower()
                    if "index of" in body or "directory listing" in body or "<pre>" in body and "parent directory" in body:
                        self._add_finding(
                            f"Directory Listing Enabled: {d}", "medium",
                            f"Directory listing is enabled at {d}, exposing file contents.",
                            evidence=f"URL: {self.url + d}",
                            remediation="Disable directory listing in web server configuration.",
                            endpoint=self.url + d, cvss=5.0,
                        )
            except Exception:
                continue

    def _check_default_files(self):
        for filename, severity, desc in SENSITIVE_FILES:
            try:
                resp = self.session.get(f"{self.url}/{filename}", timeout=10)
                if resp.status_code == 200 and len(resp.text) > 10:
                    # Basic validation to avoid false positives
                    if filename == ".git/HEAD" and "ref:" not in resp.text:
                        continue
                    if filename == "phpinfo.php" and "phpinfo()" not in resp.text.lower() and "php version" not in resp.text.lower():
                        continue
                    self._add_finding(
                        f"Sensitive File Exposed: {filename}", severity,
                        f"{desc}. The file {filename} is publicly accessible.",
                        evidence=f"URL: {self.url}/{filename}\nStatus: 200\nSize: {len(resp.text)} bytes\nContent preview: {resp.text[:100]}",
                        remediation=f"Remove or restrict access to {filename}.",
                        cvss={"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 2.0}.get(severity, 5.0),
                        endpoint=f"{self.url}/{filename}",
                    )
            except Exception:
                continue

    def _check_server_info(self):
        try:
            resp = self.session.get(self.url, timeout=10)
            # Check for unnecessary headers that leak info
            leak_headers = ["X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version",
                             "Server", "X-Runtime", "X-Version"]
            for h in leak_headers:
                if h in resp.headers and h not in ("Server",):
                    self._add_finding(
                        f"Information Disclosure via {h} Header", "low",
                        f"The {h} header reveals: {resp.headers[h]}",
                        evidence=f"{h}: {resp.headers[h]}",
                        remediation=f"Remove the {h} header from responses.",
                        cvss=2.0,
                    )
        except Exception:
            pass
