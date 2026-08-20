#!/usr/bin/env python3
"""
Wolf Hunter - IAST Analyzer Module
Interactive testing: data flow tracing, parameter pollution, type juggling, mass assignment.
"""

import re
import requests
from datetime import datetime
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, parse_qs, urlencode
from rich.console import Console
from rich.panel import Panel

console = Console()


class IASTAnalyzer:
    """Interactive Application Security Testing combining static and dynamic analysis."""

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
        console.print(Panel("[bold cyan]🔄 Running Interactive Analysis (IAST)[/]", border_style="cyan"))
        self._analyze_data_flow()
        self._test_parameter_pollution()
        self._test_type_juggling()
        self._test_mass_assignment()
        self._analyze_js_sources_sinks()
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ IAST complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="", tool="IAST", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "IASTAnalyzer", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url, "timestamp": datetime.now().isoformat(),
        })

    def _get_forms(self):
        """Fetch and parse all forms from the target and discovered pages."""
        forms = []
        urls_to_check = [self.url]
        endpoints = self.results.get_data("endpoints", {})
        for cat in ["login_pages", "admin_panels", "all"]:
            for path in (endpoints.get(cat, []) or [])[:20]:
                if path.startswith("http"):
                    urls_to_check.append(path)
                else:
                    urls_to_check.append(self.url + path)

        for u in urls_to_check[:15]:
            try:
                resp = self.session.get(u, timeout=10)
                soup = BeautifulSoup(resp.text, "html.parser")
                for form in soup.find_all("form"):
                    action = form.get("action", "")
                    if not action or not action.startswith("http"):
                        action = urljoin(u, action) if action else u
                    method = form.get("method", "GET").upper()
                    inputs = []
                    for inp in form.find_all(["input", "textarea", "select"]):
                        name = inp.get("name")
                        if name:
                            itype = inp.get("type", "text")
                            value = inp.get("value", "")
                            inputs.append({"name": name, "type": itype, "value": value})
                    if inputs:
                        forms.append({"url": u, "action": action, "method": method, "inputs": inputs})
            except Exception:
                continue
        return forms

    def _analyze_data_flow(self):
        """Trace user inputs through forms and check for reflection."""
        forms = self._get_forms()
        self.results.add_data("forms", forms)
        marker = "WOLFHUNTER_TRACE_7x3k9"

        for form in forms[:10]:
            data = {}
            for inp in form["inputs"]:
                if inp["type"] in ("submit", "button", "hidden"):
                    data[inp["name"]] = inp["value"] or "submit"
                else:
                    data[inp["name"]] = marker
            try:
                if form["method"] == "POST":
                    resp = self.session.post(form["action"], data=data, timeout=10, allow_redirects=True)
                else:
                    resp = self.session.get(form["action"], params=data, timeout=10, allow_redirects=True)

                if marker in resp.text:
                    # Input is reflected - potential injection point
                    reflected_params = [i["name"] for i in form["inputs"] if i["type"] not in ("submit", "button", "hidden")]
                    self.results.add_data("reflected_params", self.results.get_data("reflected_params", []) + reflected_params)
                    self._add_finding(
                        f"Input Reflection Detected at {form['action']}", "medium",
                        f"User input is reflected in the response. Parameters: {', '.join(reflected_params)}",
                        evidence=f"Form: {form['action']}\nMethod: {form['method']}\nReflected params: {reflected_params}",
                        remediation="Encode all output. Apply context-aware encoding to prevent injection.",
                        owasp="A03:2021 - Injection", cvss=5.5, endpoint=form["action"],
                    )
            except Exception:
                continue

    def _test_parameter_pollution(self):
        """Send duplicate parameters to test HTTP Parameter Pollution."""
        try:
            parsed = urlparse(self.url)
            params = parse_qs(parsed.query)
            if not params:
                # Try with a common parameter
                test_url = f"{self.url}?id=1&id=2"
                resp = self.session.get(test_url, timeout=10)
                if resp.status_code == 200:
                    return  # Can't determine impact without expected behavior
            else:
                for key in list(params.keys())[:3]:
                    test_url = f"{self.url}&{key}=WOLFPOLLUTE"
                    resp = self.session.get(test_url, timeout=10)
                    if "WOLFPOLLUTE" in resp.text:
                        self._add_finding(
                            f"HTTP Parameter Pollution on '{key}'", "medium",
                            f"Parameter '{key}' is vulnerable to HTTP Parameter Pollution.",
                            evidence=f"Duplicate parameter value reflected in response",
                            remediation="Handle duplicate parameters explicitly. Use first or last occurrence consistently.",
                            owasp="A03:2021 - Injection", cvss=4.5,
                        )
                        break
        except Exception:
            pass

    def _test_type_juggling(self):
        """Send wrong types to detected parameters."""
        forms = self.results.get_data("forms", [])
        for form in forms[:5]:
            numeric_fields = [i for i in form["inputs"] if i["type"] in ("number", "hidden") or
                              any(k in i["name"].lower() for k in ["id", "price", "qty", "quantity", "amount", "num"])]
            for field in numeric_fields[:3]:
                data = {i["name"]: i.get("value", "test") for i in form["inputs"]}
                data[field["name"]] = "abc"  # String instead of number
                try:
                    if form["method"] == "POST":
                        resp = self.session.post(form["action"], data=data, timeout=10)
                    else:
                        resp = self.session.get(form["action"], params=data, timeout=10)
                    body = resp.text.lower()
                    if any(err in body for err in ["error", "exception", "warning", "fatal", "sql", "type"]):
                        self._add_finding(
                            f"Type Juggling Error on '{field['name']}'", "low",
                            f"Sending wrong type to '{field['name']}' triggers an error response.",
                            evidence=f"Field: {field['name']}, Sent: 'abc' (string instead of number)",
                            remediation="Validate input types server-side. Return generic error messages.",
                            owasp="A04:2021 - Insecure Design", cvss=3.0, endpoint=form["action"],
                        )
                        break
                except Exception:
                    continue

    def _test_mass_assignment(self):
        """Try adding extra parameters to POST requests."""
        forms = self.results.get_data("forms", [])
        extra_params = ["role", "admin", "is_admin", "isAdmin", "privilege", "group", "level", "status", "verified"]

        for form in forms[:5]:
            if form["method"] != "POST":
                continue
            data = {i["name"]: i.get("value", "test") for i in form["inputs"]}
            original_keys = set(data.keys())
            for param in extra_params:
                if param not in original_keys:
                    data[param] = "1"
            try:
                resp = self.session.post(form["action"], data=data, timeout=10)
                if resp.status_code in (200, 302) and any(p in resp.text.lower() for p in extra_params):
                    self._add_finding(
                        "Potential Mass Assignment Vulnerability", "high",
                        f"The application may accept extra parameters that could modify user privileges.",
                        evidence=f"Extra params sent: {extra_params}\nEndpoint: {form['action']}",
                        remediation="Use allowlists for accepted parameters. Never bind user input directly to models.",
                        owasp="A04:2021 - Insecure Design", cvss=7.0, endpoint=form["action"],
                    )
                    break
            except Exception:
                continue

    def _analyze_js_sources_sinks(self):
        """Analyze JavaScript for DOM XSS sources and sinks."""
        try:
            resp = self.session.get(self.url, timeout=10)
            soup = BeautifulSoup(resp.text, "html.parser")
            js_code = ""
            for script in soup.find_all("script"):
                if script.string:
                    js_code += script.string + "\n"
            # Also fetch external JS files
            for script in soup.find_all("script", src=True):
                src = script["src"]
                if not src.startswith("http"):
                    src = urljoin(self.url, src)
                try:
                    js_resp = self.session.get(src, timeout=10)
                    js_code += js_resp.text + "\n"
                except Exception:
                    continue

            sources = []
            sinks = []
            source_patterns = ["location.hash", "location.search", "location.href", "document.URL",
                                "document.documentURI", "document.referrer", "window.name",
                                "postMessage", "localStorage", "sessionStorage"]
            sink_patterns = ["eval(", "innerHTML", "outerHTML", "document.write(", "document.writeln(",
                              ".html(", "setTimeout(", "setInterval(", "Function(", "execScript("]

            for src_p in source_patterns:
                if src_p in js_code:
                    sources.append(src_p)
            for sink_p in sink_patterns:
                if sink_p in js_code:
                    sinks.append(sink_p)

            if sources and sinks:
                self._add_finding(
                    "Potential DOM-based XSS (Source-Sink)", "high",
                    f"JavaScript contains both DOM XSS sources and sinks, indicating potential DOM-based XSS.",
                    evidence=f"Sources: {', '.join(sources)}\nSinks: {', '.join(sinks)}",
                    remediation="Sanitize all DOM sources before passing to sinks. Use textContent instead of innerHTML.",
                    owasp="A03:2021 - Injection", cvss=6.5,
                )
        except Exception:
            pass
