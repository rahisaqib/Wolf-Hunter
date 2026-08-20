#!/usr/bin/env python3
"""
Wolf Hunter - Brute Forcer Module
Login brute force testing with hydra, medusa — REQUIRES EXPLICIT USER PERMISSION.
"""

import re
import os
import requests
from datetime import datetime
from bs4 import BeautifulSoup
from rich.console import Console
from rich.panel import Panel

console = Console()


class BruteForcer:
    """Login brute force testing using hydra/medusa. Permission-gated."""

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
        if not self.config.get("allow_brute_force"):
            console.print("  [dim yellow]⚠ Brute force testing skipped (not authorized)[/]")
            return self.findings

        console.print(Panel("[bold red]🔓 Running Brute Force Testing (AUTHORIZED)[/]", border_style="red"))
        login_pages = self._detect_login_pages()
        if login_pages:
            self._default_credentials_check(login_pages)
            self._run_hydra(login_pages)
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ Brute force complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="A07:2021 - Identification & Authentication Failures", tool="", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "BruteForcer", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url, "timestamp": datetime.now().isoformat(),
        })

    def _detect_login_pages(self):
        """Find login pages from endpoint discovery results."""
        login_pages = []
        endpoints = self.results.get_data("endpoints", {})
        known_logins = endpoints.get("login_pages", [])
        for path in known_logins:
            full_url = path if path.startswith("http") else self.url + path
            login_pages.append(full_url)

        # Check common login paths
        common_logins = ["/login", "/signin", "/auth/login", "/admin/login", "/wp-login.php",
                          "/administrator", "/user/login", "/account/login"]
        for path in common_logins:
            if path not in known_logins:
                try:
                    resp = self.session.get(self.url + path, timeout=10)
                    if resp.status_code == 200 and any(k in resp.text.lower() for k in ["password", "login", "sign in"]):
                        login_pages.append(self.url + path)
                except Exception:
                    continue

        console.print(f"  [dim]Found {len(login_pages)} login page(s)[/]")
        return login_pages[:5]

    def _identify_form_fields(self, url):
        """Parse login form to identify username/password field names."""
        try:
            resp = self.session.get(url, timeout=10)
            soup = BeautifulSoup(resp.text, "html.parser")
            form = soup.find("form")
            if not form:
                return None

            fields = {"action": url, "method": "POST", "user_field": None, "pass_field": None,
                       "extra_fields": {}, "fail_string": ""}

            action = form.get("action", "")
            if action:
                if not action.startswith("http"):
                    from urllib.parse import urljoin
                    action = urljoin(url, action)
                fields["action"] = action

            fields["method"] = form.get("method", "POST").upper()

            for inp in form.find_all("input"):
                name = inp.get("name", "")
                itype = inp.get("type", "text").lower()
                if itype == "password" or "pass" in name.lower():
                    fields["pass_field"] = name
                elif itype in ("text", "email") or any(k in name.lower() for k in ["user", "email", "login", "name"]):
                    if not fields["user_field"]:
                        fields["user_field"] = name
                elif itype == "hidden":
                    fields["extra_fields"][name] = inp.get("value", "")

            # Determine failure string
            for text in ["invalid", "incorrect", "wrong", "failed", "error", "denied"]:
                fields["fail_string"] = text
                break

            if fields["user_field"] and fields["pass_field"]:
                return fields
        except Exception:
            pass
        return None

    def _default_credentials_check(self, login_pages):
        """Try common default credentials."""
        default_creds = [
            ("admin", "admin"), ("admin", "password"), ("admin", "123456"),
            ("administrator", "administrator"), ("root", "root"), ("root", "toor"),
            ("test", "test"), ("guest", "guest"), ("user", "user"),
            ("admin", "admin123"), ("admin", "12345"), ("demo", "demo"),
        ]

        for login_url in login_pages[:3]:
            fields = self._identify_form_fields(login_url)
            if not fields:
                continue

            console.print(f"  [dim]Testing default credentials on {login_url}...[/]")
            for username, password in default_creds:
                try:
                    data = dict(fields["extra_fields"])
                    data[fields["user_field"]] = username
                    data[fields["pass_field"]] = password
                    resp = self.session.post(fields["action"], data=data, timeout=10, allow_redirects=True)
                    # Check for successful login indicators
                    body = resp.text.lower()
                    if (resp.status_code in (200, 302) and
                        not any(fail in body for fail in ["invalid", "incorrect", "wrong", "failed", "error", "denied", "login"]) and
                        any(success in body for success in ["dashboard", "welcome", "logout", "profile", "admin", "account"])):
                        self._add_finding(
                            f"Default Credentials Found: {username}/{password}", "critical",
                            f"Login successful with default credentials at {login_url}.",
                            evidence=f"Username: {username}\nPassword: {password}\nLogin URL: {login_url}",
                            remediation="Change all default credentials immediately. Enforce strong password policies.",
                            tool="manual", endpoint=login_url, cvss=9.5,
                        )
                        return
                except Exception:
                    continue

    def _run_hydra(self, login_pages):
        """Run hydra for brute force authentication testing."""
        if not self.executor.is_available("hydra"):
            if self.executor.is_available("medusa"):
                self._run_medusa(login_pages)
            return

        for login_url in login_pages[:2]:
            fields = self._identify_form_fields(login_url)
            if not fields:
                continue

            # Build hydra form string
            from urllib.parse import urlparse
            parsed = urlparse(fields["action"])
            path = parsed.path or "/login"
            hostname = self.target_info.get("hostname", parsed.hostname)

            # Build post data string for hydra
            post_data = f"{fields['user_field']}=^USER^&{fields['pass_field']}=^PASS^"
            for k, v in fields["extra_fields"].items():
                post_data += f"&{k}={v}"

            fail_str = fields.get("fail_string", "invalid")

            # Use limited wordlists for safety
            user_list = self.config.get("wordlists", {}).get("users", "")
            pass_list = self.config.get("wordlists", {}).get("passwords", "")

            if not user_list or not os.path.exists(user_list):
                # Create a small default user list
                user_list = "/tmp/wh_users.txt"
                with open(user_list, "w") as f:
                    f.write("\n".join(["admin", "administrator", "root", "user", "test", "guest"]))

            if not pass_list or not os.path.exists(pass_list):
                pass_list = "/tmp/wh_passwords.txt"
                with open(pass_list, "w") as f:
                    f.write("\n".join(["admin", "password", "123456", "12345", "root",
                                       "test", "guest", "admin123", "password123", "letmein"]))

            scheme = "https" if self.target_info.get("is_https") else "http"
            port = self.target_info.get("port", 80)

            mode = self.config.get("scan_mode", "standard")
            # Scale threads by mode; keep quick conservative. -V verbose,
            # -f stop on first hit, -e nsr also tries null/user/reversed passwords.
            threads = {"quick": "4", "standard": "16", "deep": "32"}.get(mode, "16")
            timeout = {"quick": 300, "standard": 600, "deep": 1200}.get(mode, 600)

            args = [
                "-L", user_list, "-P", pass_list,
                "-s", str(port), "-f",
                "-t", threads,
                "-V", "-e", "nsr",
                "-W", "2",  # 2 second wait
                hostname,
                f"{scheme}-post-form",
                f"{path}:{post_data}:F={fail_str}",
            ]

            console.print(f"  [dim]Running hydra against {login_url}...[/]")
            rc, stdout, _ = self.executor.run_tool("hydra", args, timeout=timeout)
            if rc in (0, None) and stdout:
                # Parse hydra output for found credentials
                creds = re.findall(r"login:\s*(\S+)\s*password:\s*(\S+)", stdout)
                for user, passwd in creds:
                    self._add_finding(
                        f"Credentials Found via Brute Force: {user}", "critical",
                        f"Hydra found valid credentials for {login_url}.",
                        evidence=f"Username: {user}\nPassword: {passwd}\nEndpoint: {login_url}",
                        remediation="Implement account lockout, rate limiting, CAPTCHA, and enforce strong passwords.",
                        tool="hydra", endpoint=login_url, cvss=9.5,
                    )

    def _run_medusa(self, login_pages):
        """Fallback brute force with medusa."""
        console.print("  [dim]Hydra not available, trying medusa...[/]")
        # Medusa HTTP module
        hostname = self.target_info.get("hostname", "")
        if not hostname:
            return
        mode = self.config.get("scan_mode", "standard")
        # Scale threads by mode; -e ns tries null + username-as-password,
        # -f stops on first success. Keep target/service/list args intact.
        threads = {"quick": "4", "standard": "16", "deep": "32"}.get(mode, "16")
        timeout = {"quick": 300, "standard": 600, "deep": 1200}.get(mode, 600)
        args = ["-h", hostname, "-U", "/tmp/wh_users.txt", "-P", "/tmp/wh_passwords.txt",
                "-M", "http", "-m", f"DIR:{self.url}", "-t", threads, "-e", "ns", "-f"]
        rc, stdout, _ = self.executor.run_tool("medusa", args, timeout=timeout)
        if rc in (0, None) and stdout and "SUCCESS" in stdout:
            self._add_finding(
                "Credentials Found via Brute Force (Medusa)", "critical",
                "Medusa found valid credentials.",
                evidence=stdout[:500], tool="medusa", cvss=9.5,
            )
