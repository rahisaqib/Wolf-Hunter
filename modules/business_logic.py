#!/usr/bin/env python3
"""
Wolf Hunter - Business Logic Tester Module
Parameter manipulation, workflow bypass, race conditions, boundary testing.
"""

import re
import time
import requests
import threading
from datetime import datetime
from urllib.parse import urlparse, parse_qs, urlencode
from rich.console import Console
from rich.panel import Panel

console = Console()


class BusinessLogicTester:
    """Test for business logic flaws."""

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
        console.print(Panel("[bold cyan]🧠 Running Business Logic Testing[/]", border_style="cyan"))
        self._test_parameter_manipulation()
        self._test_negative_values()
        self._test_race_condition()
        self._test_account_enumeration()
        self._test_workflow_bypass()
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ Business logic testing complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="A04:2021 - Insecure Design", tool="Business Logic", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "BusinessLogicTester", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url, "timestamp": datetime.now().isoformat(),
        })

    def _test_parameter_manipulation(self):
        """Test for price/quantity manipulation in forms."""
        forms = self.results.get_data("forms", [])
        for form in forms[:5]:
            for inp in form["inputs"]:
                name_lower = inp["name"].lower()
                if any(k in name_lower for k in ["price", "cost", "amount", "total", "qty", "quantity", "discount"]):
                    data = {i["name"]: i.get("value", "1") for i in form["inputs"]}
                    # Try setting price to 0 or 1 cent
                    data[inp["name"]] = "0.01"
                    try:
                        resp = self.session.post(form["action"], data=data, timeout=10)
                        if resp.status_code in (200, 302):
                            body = resp.text.lower()
                            if any(k in body for k in ["success", "order", "confirmed", "thank", "receipt"]):
                                self._add_finding(
                                    f"Price Manipulation on '{inp['name']}'", "high",
                                    f"Parameter '{inp['name']}' can be manipulated to alter pricing.",
                                    evidence=f"Field: {inp['name']}\nValue sent: 0.01\nForm: {form['action']}",
                                    remediation="Validate all pricing server-side. Never trust client-supplied prices.",
                                    cvss=7.5, endpoint=form["action"],
                                )
                    except Exception:
                        continue

    def _test_negative_values(self):
        """Test with negative numbers for quantity/amount fields."""
        forms = self.results.get_data("forms", [])
        for form in forms[:5]:
            for inp in form["inputs"]:
                name_lower = inp["name"].lower()
                if any(k in name_lower for k in ["qty", "quantity", "amount", "count", "num"]):
                    data = {i["name"]: i.get("value", "1") for i in form["inputs"]}
                    data[inp["name"]] = "-1"
                    try:
                        resp = self.session.post(form["action"], data=data, timeout=10)
                        if resp.status_code in (200, 302):
                            body = resp.text.lower()
                            if not any(k in body for k in ["error", "invalid", "must be positive", "minimum"]):
                                self._add_finding(
                                    f"Negative Value Accepted for '{inp['name']}'", "medium",
                                    f"The application accepts negative values for '{inp['name']}'.",
                                    evidence=f"Field: {inp['name']}\nValue sent: -1\nNo error returned",
                                    remediation="Validate that numeric inputs are within expected ranges server-side.",
                                    cvss=5.0, endpoint=form["action"],
                                )
                    except Exception:
                        continue

    def _test_race_condition(self):
        """Test for race conditions by sending concurrent requests."""
        forms = self.results.get_data("forms", [])
        if not forms:
            return
        form = forms[0]
        data = {i["name"]: i.get("value", "test") for i in form["inputs"]}
        results = []

        def send_request():
            try:
                resp = self.session.post(form["action"], data=data, timeout=10)
                results.append(resp.status_code)
            except Exception:
                pass

        threads = []
        for _ in range(5):
            t = threading.Thread(target=send_request)
            threads.append(t)
            t.start()
        for t in threads:
            t.join(timeout=15)

        if len(results) >= 5 and all(r in (200, 302) for r in results):
            self._add_finding(
                "Potential Race Condition", "medium",
                "All concurrent requests were processed without any blocking. May indicate race condition vulnerability.",
                evidence=f"5 concurrent requests all returned success. Form: {form['action']}",
                remediation="Implement mutex/locking for critical operations. Use database-level constraints.",
                cvss=5.5, endpoint=form["action"],
            )

    def _test_account_enumeration(self):
        """Check if login page reveals whether username exists."""
        login_pages = self.results.get_data("login_pages", [])
        endpoints = self.results.get_data("endpoints", {})
        if not login_pages:
            login_pages = endpoints.get("login_pages", [])

        for lp in login_pages[:2]:
            login_url = lp if lp.startswith("http") else self.url + lp
            try:
                resp = self.session.get(login_url, timeout=10)
                from bs4 import BeautifulSoup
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
                    elif itype in ("text", "email") or "user" in name or "email" in name:
                        user_field = user_field or inp.get("name")
                if not user_field or not pass_field:
                    continue

                action = form.get("action", "")
                if action and not action.startswith("http"):
                    from urllib.parse import urljoin
                    action = urljoin(login_url, action)
                elif not action:
                    action = login_url

                # Test with non-existent user
                resp1 = self.session.post(action, data={user_field: "nonexistent_user_wh123", pass_field: "wrongpass"}, timeout=10)
                # Test with common user
                resp2 = self.session.post(action, data={user_field: "admin", pass_field: "wrongpass123"}, timeout=10)

                # Compare responses
                if resp1.text != resp2.text and len(resp1.text) != len(resp2.text):
                    diff = abs(len(resp1.text) - len(resp2.text))
                    if diff > 20:
                        self._add_finding(
                            "Account Enumeration via Login Response", "medium",
                            "Login page returns different responses for valid vs invalid usernames.",
                            evidence=f"Response length diff: {diff} bytes between valid and invalid usernames",
                            remediation="Return identical error messages for invalid username and invalid password.",
                            owasp="A07:2021 - Identification & Authentication Failures",
                            cvss=5.0, endpoint=login_url,
                        )
                        break
            except Exception:
                continue

    def _test_workflow_bypass(self):
        """Test if multi-step workflows can be bypassed."""
        endpoints = self.results.get_data("endpoints", {})
        all_paths = endpoints.get("all", [])
        step_paths = [p for p in all_paths if any(k in p.lower() for k in
                       ["step2", "step3", "confirm", "checkout", "payment", "final", "complete", "verify"])]
        for path in step_paths[:3]:
            try:
                test_url = path if path.startswith("http") else self.url + path
                resp = self.session.get(test_url, timeout=10)
                if resp.status_code == 200:
                    body = resp.text.lower()
                    if not any(k in body for k in ["login", "error", "unauthorized", "redirect", "step 1", "start"]):
                        self._add_finding(
                            f"Workflow Step Bypass: {path}", "medium",
                            f"Multi-step workflow step can be accessed directly without prior steps.",
                            evidence=f"Direct access to {path} returned status 200 without prior steps.",
                            remediation="Validate workflow state server-side. Ensure prior steps are completed.",
                            cvss=5.5, endpoint=test_url,
                        )
            except Exception:
                continue
