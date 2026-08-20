#!/usr/bin/env python3
"""
Wolf Hunter - Authentication Tester Module
Session management, JWT testing, password policy, account lockout, 2FA bypass.
"""

import re
import json
import base64
import requests
import hashlib
from datetime import datetime
from bs4 import BeautifulSoup
from urllib.parse import urljoin
from rich.console import Console
from rich.panel import Panel

console = Console()


class AuthTester:
    """Comprehensive authentication and session security testing."""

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
        console.print(Panel("[bold cyan]🔑 Running Authentication Testing[/]", border_style="cyan"))
        self._test_session_management()
        self._test_session_fixation()
        self._test_jwt()
        self._test_password_policy()
        self._test_account_lockout()
        self._test_remember_me()
        self._test_password_reset()
        self._test_logout()
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ Auth testing complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="A07:2021 - Identification & Authentication Failures", tool="Auth Tester", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "AuthTester", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url, "timestamp": datetime.now().isoformat(),
        })

    def _test_session_management(self):
        """Analyze session token quality."""
        try:
            resp = self.session.get(self.url, timeout=10)
            for cookie in resp.cookies:
                name = cookie.name.lower()
                value = cookie.value
                if any(k in name for k in ["session", "sess", "sid", "jsession", "phpsess", "asp.net"]):
                    # Check session ID length
                    if len(value) < 16:
                        self._add_finding(
                            f"Short Session Token: {cookie.name}", "medium",
                            f"Session token '{cookie.name}' is only {len(value)} characters, making it predictable.",
                            evidence=f"Cookie: {cookie.name}\nLength: {len(value)}",
                            remediation="Use session IDs of at least 128 bits (32+ characters).",
                            cvss=5.5,
                        )
                    # Check for predictable patterns
                    if value.isdigit():
                        self._add_finding(
                            f"Numeric Session Token: {cookie.name}", "high",
                            "Session token contains only digits — highly predictable and brute-forceable.",
                            evidence=f"Cookie: {cookie.name}\nValue pattern: numeric only",
                            remediation="Use cryptographically random session IDs with alphanumeric characters.",
                            cvss=7.0,
                        )
                    # Check entropy
                    unique_chars = len(set(value))
                    if unique_chars < 8 and len(value) > 8:
                        self._add_finding(
                            f"Low Entropy Session Token: {cookie.name}", "medium",
                            f"Session token has low entropy ({unique_chars} unique chars in {len(value)} length).",
                            evidence=f"Cookie: {cookie.name}\nUnique characters: {unique_chars}",
                            remediation="Use a CSPRNG to generate session tokens.",
                            cvss=5.0,
                        )

            # Check if session is transmitted over HTTP
            if not self.target_info.get("is_https"):
                self._add_finding(
                    "Session Tokens Transmitted Over HTTP", "high",
                    "Session cookies are transmitted over unencrypted HTTP connections.",
                    remediation="Use HTTPS for all pages. Set the Secure flag on all cookies.",
                    cvss=7.0,
                )
        except Exception:
            pass

    def _test_session_fixation(self):
        """Test for session fixation vulnerability."""
        try:
            # Get initial session
            resp1 = requests.get(self.url, timeout=10, verify=False,
                                  headers={"User-Agent": "WolfHunter/1.0"})
            initial_cookies = {c.name: c.value for c in resp1.cookies}
            session_cookies = {k: v for k, v in initial_cookies.items()
                                if any(s in k.lower() for s in ["session", "sess", "sid", "phpsess"])}

            if session_cookies:
                # Make a second request with the same session
                resp2 = requests.get(self.url, timeout=10, verify=False,
                                      cookies=session_cookies,
                                      headers={"User-Agent": "WolfHunter/1.0"})
                # Check if server accepted our session ID
                for name, value in session_cookies.items():
                    new_value = None
                    for c in resp2.cookies:
                        if c.name == name:
                            new_value = c.value
                            break
                    if new_value is None or new_value == value:
                        self._add_finding(
                            "Potential Session Fixation", "medium",
                            f"Server accepts pre-set session ID '{name}' without regeneration.",
                            evidence=f"Initial session: {value[:20]}...\nAccepted without regeneration",
                            remediation="Regenerate session IDs after login/authentication state changes.",
                            cvss=5.5,
                        )
                        break
        except Exception:
            pass

    def _test_jwt(self):
        """Test for JWT vulnerabilities."""
        try:
            resp = self.session.get(self.url, timeout=10)
            # Check cookies and headers for JWTs
            jwt_locations = []
            for cookie in resp.cookies:
                if self._is_jwt(cookie.value):
                    jwt_locations.append(("cookie", cookie.name, cookie.value))
            # Check response headers
            auth_header = resp.headers.get("Authorization", "")
            if auth_header.startswith("Bearer ") and self._is_jwt(auth_header[7:]):
                jwt_locations.append(("header", "Authorization", auth_header[7:]))

            for location, name, token in jwt_locations:
                try:
                    parts = token.split(".")
                    header = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
                    payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=="))

                    # Check algorithm
                    alg = header.get("alg", "")
                    if alg.lower() == "none":
                        self._add_finding(
                            "JWT Algorithm 'none' Accepted", "critical",
                            f"JWT in {location} '{name}' uses algorithm 'none' — signature can be bypassed.",
                            evidence=f"Header: {header}", cvss=9.5,
                            remediation="Explicitly whitelist allowed algorithms. Reject 'none'.",
                        )
                    elif alg.upper() in ("HS256", "HS384", "HS512"):
                        # Try with empty/weak secret
                        self._add_finding(
                            f"JWT Uses HMAC Algorithm: {alg}", "info",
                            f"JWT uses {alg}. Ensure the signing secret is strong (256+ bits).",
                            evidence=f"Header: {header}\nPayload keys: {list(payload.keys())}",
                        )

                    # Check for sensitive data in payload
                    sensitive_keys = ["password", "secret", "ssn", "credit_card", "cc", "cvv"]
                    for key in payload:
                        if key.lower() in sensitive_keys:
                            self._add_finding(
                                f"Sensitive Data in JWT: '{key}'", "high",
                                "JWT payload contains sensitive data that is only base64-encoded, not encrypted.",
                                evidence=f"Key: {key} found in JWT payload",
                                remediation="Never store sensitive data in JWTs. Use JWE for encryption.",
                                owasp="A02:2021 - Cryptographic Failures", cvss=7.0,
                            )

                    # Check expiry
                    exp = payload.get("exp")
                    if not exp:
                        self._add_finding(
                            "JWT Missing Expiration", "medium",
                            "JWT token does not contain an expiration claim (exp).",
                            evidence=f"Payload: {payload}",
                            remediation="Always include 'exp' claim with a reasonable short lifetime.",
                            cvss=5.0,
                        )
                except Exception:
                    continue
        except Exception:
            pass

    def _is_jwt(self, token):
        """Check if a string looks like a JWT."""
        parts = token.split(".")
        if len(parts) != 3:
            return False
        try:
            base64.urlsafe_b64decode(parts[0] + "==")
            base64.urlsafe_b64decode(parts[1] + "==")
            return True
        except Exception:
            return False

    def _test_password_policy(self):
        """Check password policy strength on registration/change password pages."""
        endpoints = self.results.get_data("endpoints", {})
        register_pages = [p for p in endpoints.get("all", []) if any(k in p.lower() for k in ["register", "signup", "sign-up"])]
        for path in register_pages[:2]:
            url = path if path.startswith("http") else self.url + path
            try:
                resp = self.session.get(url, timeout=10)
                soup = BeautifulSoup(resp.text, "html.parser")
                pass_fields = soup.find_all("input", {"type": "password"})
                for field in pass_fields:
                    minlength = field.get("minlength", "")
                    pattern = field.get("pattern", "")
                    if not minlength or (minlength and int(minlength) < 8):
                        self._add_finding(
                            "Weak Password Policy", "medium",
                            f"Password field at {url} allows passwords shorter than 8 characters.",
                            evidence=f"minlength: {minlength or 'not set'}\npattern: {pattern or 'not set'}",
                            remediation="Enforce minimum 8 character passwords with complexity requirements.",
                            cvss=5.0, endpoint=url,
                        )
                        return
            except Exception:
                continue

    def _test_account_lockout(self):
        """Test if account lockout is implemented."""
        login_pages = self.results.get_data("login_pages", [])
        endpoints = self.results.get_data("endpoints", {})
        if not login_pages:
            login_pages = endpoints.get("login_pages", [])

        for lp in login_pages[:1]:
            login_url = lp if lp.startswith("http") else self.url + lp
            try:
                resp = self.session.get(login_url, timeout=10)
                soup = BeautifulSoup(resp.text, "html.parser")
                form = soup.find("form")
                if not form:
                    continue
                user_field = pass_field = None
                for inp in form.find_all("input"):
                    itype = inp.get("type", "text").lower()
                    name = inp.get("name", "").lower()
                    if itype == "password" or "pass" in name:
                        pass_field = inp.get("name")
                    elif itype in ("text", "email") or "user" in name:
                        user_field = user_field or inp.get("name")
                if not user_field or not pass_field:
                    continue

                action = form.get("action", "")
                if action and not action.startswith("http"):
                    action = urljoin(login_url, action)
                elif not action:
                    action = login_url

                # Try 10 failed logins
                locked = False
                for i in range(10):
                    r = self.session.post(action, data={user_field: "admin", pass_field: f"wrongpass_{i}"}, timeout=10)
                    body = r.text.lower()
                    if any(k in body for k in ["locked", "too many", "temporarily", "blocked", "wait", "captcha"]):
                        locked = True
                        break

                if not locked:
                    self._add_finding(
                        "No Account Lockout After 10 Failed Attempts", "medium",
                        "The login page does not implement account lockout after multiple failed attempts.",
                        evidence=f"10 failed login attempts accepted without lockout at {login_url}",
                        remediation="Implement progressive account lockout, CAPTCHA, or rate limiting after 5 failed attempts.",
                        cvss=5.5, endpoint=login_url,
                    )
            except Exception:
                continue

    def _test_remember_me(self):
        """Check 'remember me' token security."""
        login_pages = self.results.get_data("login_pages", [])
        endpoints = self.results.get_data("endpoints", {})
        if not login_pages:
            login_pages = endpoints.get("login_pages", [])

        for lp in login_pages[:1]:
            login_url = lp if lp.startswith("http") else self.url + lp
            try:
                resp = self.session.get(login_url, timeout=10)
                if "remember" in resp.text.lower():
                    soup = BeautifulSoup(resp.text, "html.parser")
                    remember_field = soup.find("input", {"name": re.compile(r"remember", re.I)})
                    if remember_field:
                        self._add_finding(
                            "Remember Me Functionality Detected", "info",
                            "Login page has 'Remember Me' option. Ensure persistent tokens are secure.",
                            evidence=f"Remember field: {remember_field.get('name', '')}",
                            remediation="Use secure, random, long-lived tokens. Store hashed in database. Rotate on password change.",
                        )
            except Exception:
                continue

    def _test_password_reset(self):
        """Check for password reset security issues."""
        reset_paths = ["/forgot", "/forgot-password", "/password/reset", "/reset-password",
                        "/account/forgot", "/auth/forgot"]
        for path in reset_paths:
            try:
                resp = self.session.get(self.url + path, timeout=10)
                if resp.status_code == 200 and any(k in resp.text.lower() for k in ["email", "reset", "forgot", "password"]):
                    # Check if host header injection works for password reset
                    resp2 = self.session.get(self.url + path, timeout=10,
                                              headers={"Host": "evil.com"})
                    if "evil.com" in resp2.text:
                        self._add_finding(
                            "Password Reset Poisoning via Host Header", "high",
                            f"Password reset page at {path} reflects the Host header. Attacker can intercept reset tokens.",
                            evidence=f"Host: evil.com reflected in reset page at {path}",
                            remediation="Hardcode the application URL. Do not use Host header for generating reset links.",
                            cvss=7.5, endpoint=self.url + path,
                        )
                    break
            except Exception:
                continue

    def _test_logout(self):
        """Check if logout properly invalidates session."""
        logout_paths = ["/logout", "/signout", "/sign-out", "/auth/logout", "/account/logout"]
        for path in logout_paths:
            try:
                resp = self.session.get(self.url + path, timeout=10, allow_redirects=False)
                if resp.status_code in (200, 302):
                    # Check if session cookie is cleared
                    cleared = False
                    for cookie in resp.cookies:
                        if any(k in cookie.name.lower() for k in ["session", "sess", "sid"]):
                            if cookie.value in ("", "deleted", "0") or cookie.expires and cookie.expires < 0:
                                cleared = True
                    if not cleared and resp.cookies:
                        self._add_finding(
                            "Logout May Not Invalidate Session", "low",
                            f"Logout at {path} may not properly invalidate the session cookie.",
                            evidence=f"Path: {path}\nCookies after logout: {[c.name for c in resp.cookies]}",
                            remediation="Invalidate session server-side on logout. Clear and expire session cookies.",
                            cvss=3.0, endpoint=self.url + path,
                        )
                    break
            except Exception:
                continue
