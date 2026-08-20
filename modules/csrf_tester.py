#!/usr/bin/env python3
"""
Wolf Hunter - CSRF Tester Module
Cross-Site Request Forgery detection on forms and state-changing endpoints.
"""

import re
import requests
from datetime import datetime
from bs4 import BeautifulSoup
from urllib.parse import urljoin
from rich.console import Console
from rich.panel import Panel

console = Console()


class CSRFTester:
    """Detect missing CSRF protections on forms and endpoints."""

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
        console.print(Panel("[bold cyan]🛡️  Running CSRF Testing[/]", border_style="cyan"))
        self._test_forms_for_csrf()
        self._test_samesite_cookies()
        self._test_referer_validation()
        self._test_custom_header_requirement()
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ CSRF testing complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="A01:2021 - Broken Access Control", tool="CSRF Tester", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "CSRFTester", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url, "timestamp": datetime.now().isoformat(),
        })

    def _get_all_forms(self):
        """Get all forms from target and discovered pages."""
        forms = self.results.get_data("forms", [])
        if forms:
            return forms
        # Fall back to scraping
        urls_to_check = [self.url]
        endpoints = self.results.get_data("endpoints", {})
        for cat in ["login_pages", "admin_panels"]:
            for path in (endpoints.get(cat, []) or [])[:10]:
                urls_to_check.append(path if path.startswith("http") else self.url + path)

        all_forms = []
        for u in urls_to_check[:15]:
            try:
                resp = self.session.get(u, timeout=10)
                soup = BeautifulSoup(resp.text, "html.parser")
                for form in soup.find_all("form"):
                    method = form.get("method", "GET").upper()
                    action = form.get("action", "")
                    if not action or not action.startswith("http"):
                        action = urljoin(u, action) if action else u
                    inputs = []
                    has_csrf_token = False
                    for inp in form.find_all(["input", "textarea", "select"]):
                        name = inp.get("name", "")
                        itype = inp.get("type", "text")
                        value = inp.get("value", "")
                        if name:
                            inputs.append({"name": name, "type": itype, "value": value})
                        # Check for CSRF token indicators
                        if any(t in name.lower() for t in ["csrf", "token", "_token", "xsrf", "nonce", "authenticity"]):
                            has_csrf_token = True
                    all_forms.append({
                        "url": u, "action": action, "method": method,
                        "inputs": inputs, "has_csrf_token": has_csrf_token,
                    })
            except Exception:
                continue
        return all_forms

    def _test_forms_for_csrf(self):
        """Check all POST forms for CSRF token presence."""
        forms = self._get_all_forms()
        vulnerable_forms = []

        for form in forms:
            if form["method"] != "POST":
                continue
            if not form.get("has_csrf_token"):
                # Verify the form is state-changing (not just search)
                input_names = [i["name"].lower() for i in form["inputs"]]
                is_state_changing = any(k in " ".join(input_names) for k in [
                    "password", "email", "name", "address", "phone", "amount",
                    "delete", "update", "edit", "submit", "save", "admin",
                    "role", "setting", "config", "profile", "transfer", "pay",
                ])
                if is_state_changing or any(k in form["action"].lower() for k in [
                    "login", "register", "update", "delete", "edit", "settings",
                    "profile", "password", "admin", "checkout", "transfer",
                ]):
                    vulnerable_forms.append(form)

        if vulnerable_forms:
            for vf in vulnerable_forms[:5]:
                self._add_finding(
                    f"Missing CSRF Protection: {vf['action']}", "medium",
                    f"POST form at {vf['action']} lacks CSRF token protection.",
                    evidence=f"Form URL: {vf['url']}\nAction: {vf['action']}\nMethod: POST\n"
                              f"Fields: {[i['name'] for i in vf['inputs']]}",
                    remediation="Add CSRF tokens to all state-changing forms. Use SameSite cookie attribute.",
                    cvss=5.5, endpoint=vf["action"],
                )

    def _test_samesite_cookies(self):
        """Check if session cookies have SameSite attribute."""
        try:
            resp = self.session.get(self.url, timeout=10)
            set_cookie = resp.headers.get("Set-Cookie", "")
            if set_cookie and "samesite" not in set_cookie.lower():
                self._add_finding(
                    "Session Cookie Missing SameSite Attribute", "medium",
                    "Session cookies do not have the SameSite attribute, reducing CSRF protection.",
                    evidence=f"Set-Cookie: {set_cookie[:200]}",
                    remediation="Set SameSite=Strict or SameSite=Lax on all session cookies.",
                    cvss=4.5,
                )
        except Exception:
            pass

    def _test_referer_validation(self):
        """Test if the server validates the Referer/Origin header."""
        forms = self._get_all_forms()
        post_forms = [f for f in forms if f["method"] == "POST"]

        for form in post_forms[:3]:
            data = {i["name"]: i.get("value", "test") for i in form["inputs"]}
            try:
                # Send request with evil Referer
                resp_evil = self.session.post(
                    form["action"], data=data, timeout=10,
                    headers={"Referer": "https://evil.com/attack", "Origin": "https://evil.com"},
                )
                # Send normal request
                resp_normal = self.session.post(
                    form["action"], data=data, timeout=10,
                    headers={"Referer": self.url, "Origin": self.url},
                )
                # If both succeed similarly, Referer is not validated
                if resp_evil.status_code == resp_normal.status_code and abs(len(resp_evil.text) - len(resp_normal.text)) < 100:
                    self._add_finding(
                        f"No Referer/Origin Validation: {form['action']}", "low",
                        "The server does not validate Referer/Origin headers on POST requests.",
                        evidence=f"Both evil.com and legitimate Referer accepted.\nEndpoint: {form['action']}",
                        remediation="Validate Referer/Origin headers for CSRF protection (defense in depth).",
                        cvss=3.0, endpoint=form["action"],
                    )
                    break
            except Exception:
                continue

    def _test_custom_header_requirement(self):
        """Check if API endpoints require custom headers (anti-CSRF for AJAX)."""
        api_endpoints = self.results.get_data("api_endpoints_detail", [])
        for ep in api_endpoints[:5]:
            try:
                # Try without any custom headers
                resp = self.session.post(self.url + ep["path"], timeout=10,
                                          json={"test": "data"})
                if resp.status_code in (200, 201):
                    self._add_finding(
                        f"API Accepts Requests Without CSRF Header: {ep['path']}", "low",
                        "API endpoint accepts POST requests without requiring X-Requested-With or custom CSRF headers.",
                        evidence=f"Endpoint: {ep['path']}\nStatus: {resp.status_code}",
                        remediation="Require X-Requested-With or custom CSRF headers for API requests.",
                        cvss=3.0,
                    )
                    break
            except Exception:
                continue
