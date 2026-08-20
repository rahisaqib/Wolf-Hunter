#!/usr/bin/env python3
"""
Wolf Hunter - API Security Tester Module
API endpoint discovery, auth bypass, rate limiting, GraphQL, IDOR testing.
"""

import re
import json
import time
import requests
from datetime import datetime
from rich.console import Console
from rich.panel import Panel

console = Console()


class APITester:
    """API Security Testing — discover and test API endpoints."""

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
        self.api_endpoints = []

    def run(self):
        console.print(Panel("[bold cyan]🔗 Running API Security Testing[/]", border_style="cyan"))
        self._discover_api_endpoints()
        if self.api_endpoints:
            self._test_auth_bypass()
            self._test_rate_limiting()
            self._test_cors_api()
            self._test_http_methods()
            self._test_graphql()
            self._test_idor()
        self._check_swagger_exposure()
        if self.executor.is_available("arjun"):
            self._run_arjun()
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ API testing complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="", tool="API Tester", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "APITester", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url, "timestamp": datetime.now().isoformat(),
        })

    def _discover_api_endpoints(self):
        """Check for common API endpoint patterns."""
        api_paths = [
            "/api", "/api/v1", "/api/v2", "/api/v3", "/rest", "/graphql",
            "/swagger", "/swagger-ui", "/swagger.json", "/swagger/v1/swagger.json",
            "/openapi.json", "/api-docs", "/v1", "/v2",
            "/.well-known/openid-configuration",
            "/api/health", "/api/status", "/api/version", "/api/config",
            "/api/users", "/api/admin", "/api/login", "/api/auth",
        ]
        endpoints = self.results.get_data("endpoints", {})
        discovered_apis = endpoints.get("api_endpoints", [])

        for path in api_paths:
            try:
                resp = self.session.get(self.url + path, timeout=10)
                if resp.status_code in (200, 201, 401, 403, 405):
                    if path not in discovered_apis:
                        discovered_apis.append(path)
                    self.api_endpoints.append({"path": path, "status": resp.status_code})
            except Exception:
                continue

        self.results.add_data("api_endpoints_detail", self.api_endpoints)
        if self.api_endpoints:
            self._add_finding(
                f"API Endpoints Discovered ({len(self.api_endpoints)})", "info",
                f"Found {len(self.api_endpoints)} API endpoints.",
                evidence="\n".join([f"{e['path']} (HTTP {e['status']})" for e in self.api_endpoints[:15]]),
                tool="API Tester",
            )

    def _test_auth_bypass(self):
        """Try accessing API endpoints without authentication."""
        for ep in self.api_endpoints[:10]:
            if ep["status"] == 200:
                try:
                    # Try accessing sensitive-looking endpoints
                    if any(k in ep["path"] for k in ["user", "admin", "config", "settings", "profile"]):
                        resp = self.session.get(self.url + ep["path"], timeout=10)
                        if resp.status_code == 200:
                            try:
                                data = resp.json()
                                if isinstance(data, (list, dict)) and data:
                                    self._add_finding(
                                        f"API Endpoint Accessible Without Auth: {ep['path']}", "high",
                                        f"Sensitive API endpoint {ep['path']} is accessible without authentication.",
                                        evidence=f"Status: {resp.status_code}\nResponse: {str(data)[:200]}",
                                        remediation="Implement proper authentication on all API endpoints.",
                                        owasp="A01:2021 - Broken Access Control", cvss=7.5,
                                        endpoint=self.url + ep["path"],
                                    )
                            except Exception:
                                pass
                except Exception:
                    continue

    def _test_rate_limiting(self):
        """Send rapid requests to check rate limiting."""
        test_ep = self.api_endpoints[0]["path"] if self.api_endpoints else "/api"
        test_url = self.url + test_ep
        status_codes = []
        try:
            for _ in range(20):
                resp = self.session.get(test_url, timeout=5)
                status_codes.append(resp.status_code)
            if 429 not in status_codes:
                self._add_finding(
                    "No API Rate Limiting Detected", "medium",
                    f"The API endpoint {test_ep} does not enforce rate limiting after 20 rapid requests.",
                    evidence=f"20 requests sent, all returned status codes: {set(status_codes)}",
                    remediation="Implement rate limiting on all API endpoints to prevent abuse.",
                    owasp="A04:2021 - Insecure Design", cvss=5.0, endpoint=test_url,
                )
        except Exception:
            pass

    def _test_cors_api(self):
        """Test CORS on API endpoints."""
        for ep in self.api_endpoints[:5]:
            try:
                resp = self.session.get(self.url + ep["path"], timeout=10,
                                         headers={"Origin": "https://evil.com"})
                acao = resp.headers.get("Access-Control-Allow-Origin", "")
                if acao == "*" or acao == "https://evil.com":
                    self._add_finding(
                        f"API CORS Misconfiguration: {ep['path']}", "high",
                        f"API endpoint has permissive CORS policy: {acao}",
                        evidence=f"ACAO: {acao}\nEndpoint: {ep['path']}",
                        remediation="Restrict CORS to trusted origins only on API endpoints.",
                        owasp="A05:2021 - Security Misconfiguration", cvss=6.5,
                        endpoint=self.url + ep["path"],
                    )
                    break
            except Exception:
                continue

    def _test_http_methods(self):
        """Test all HTTP methods on API endpoints."""
        for ep in self.api_endpoints[:5]:
            url = self.url + ep["path"]
            for method in ["PUT", "DELETE", "PATCH"]:
                try:
                    resp = self.session.request(method, url, timeout=10, json={})
                    if resp.status_code not in (404, 405, 501):
                        self._add_finding(
                            f"API Accepts {method} Method: {ep['path']}", "medium",
                            f"The API endpoint accepts {method} requests (HTTP {resp.status_code}).",
                            evidence=f"Method: {method}\nStatus: {resp.status_code}\nEndpoint: {ep['path']}",
                            remediation=f"Ensure {method} is intentional. Implement proper authorization.",
                            owasp="A01:2021 - Broken Access Control", cvss=5.0, endpoint=url,
                        )
                except Exception:
                    continue

    def _test_graphql(self):
        """Test for GraphQL introspection."""
        graphql_paths = ["/graphql", "/graphiql", "/api/graphql", "/v1/graphql"]
        introspection_query = '{"query":"{ __schema { types { name } } }"}'

        for path in graphql_paths:
            try:
                resp = self.session.post(self.url + path, timeout=10,
                                          data=introspection_query,
                                          headers={"Content-Type": "application/json"})
                if resp.status_code == 200 and "__schema" in resp.text:
                    self._add_finding(
                        f"GraphQL Introspection Enabled: {path}", "medium",
                        "GraphQL introspection is enabled, exposing the complete API schema.",
                        evidence=resp.text[:300],
                        remediation="Disable GraphQL introspection in production.",
                        owasp="A05:2021 - Security Misconfiguration", cvss=5.5,
                        endpoint=self.url + path,
                    )
                    break
            except Exception:
                continue

    def _test_idor(self):
        """Test for IDOR by trying sequential IDs."""
        for ep in self.api_endpoints[:5]:
            path = ep["path"]
            if any(k in path for k in ["user", "account", "profile", "order", "item"]):
                for test_id in [1, 2, 100, 999]:
                    test_url = f"{self.url}{path}/{test_id}"
                    try:
                        resp = self.session.get(test_url, timeout=10)
                        if resp.status_code == 200:
                            try:
                                data = resp.json()
                                if data:
                                    self._add_finding(
                                        f"Potential IDOR: {path}/{test_id}", "high",
                                        f"API returns data for sequential ID {test_id} without authorization verification.",
                                        evidence=f"URL: {test_url}\nStatus: 200\nResponse: {str(data)[:200]}",
                                        remediation="Implement object-level authorization. Verify user owns the requested resource.",
                                        owasp="A01:2021 - Broken Access Control", cvss=7.0, endpoint=test_url,
                                    )
                                    return
                            except Exception:
                                pass
                    except Exception:
                        continue

    def _check_swagger_exposure(self):
        """Check for exposed API documentation."""
        swagger_paths = ["/swagger", "/swagger-ui", "/swagger-ui.html", "/swagger.json",
                          "/swagger/v1/swagger.json", "/api-docs", "/openapi.json", "/docs"]
        for path in swagger_paths:
            try:
                resp = self.session.get(self.url + path, timeout=10)
                if resp.status_code == 200 and len(resp.text) > 100:
                    self._add_finding(
                        f"API Documentation Exposed: {path}", "medium",
                        f"API documentation is publicly accessible at {path}.",
                        evidence=f"URL: {self.url + path}\nStatus: 200\nSize: {len(resp.text)} bytes",
                        remediation="Restrict API documentation access to authenticated users only.",
                        owasp="A05:2021 - Security Misconfiguration", cvss=5.0,
                        endpoint=self.url + path,
                    )
                    break
            except Exception:
                continue

    def _run_arjun(self):
        """Discover hidden API parameters using Arjun."""
        mode = self.config.get("scan_mode", "standard")
        # Probe GET, POST, and JSON body params with higher concurrency. Keep
        # --stable (parser-critical for reliable "Found:" output).
        args = ["-u", self.url, "--stable", "-m", "GET,POST,JSON", "-t", "20"]
        if mode == "deep":
            # Deep: use a larger built-in wordlist for broader parameter coverage.
            args.extend(["-w", "large"])
        timeout = {"quick": 120, "standard": 240, "deep": 600}.get(mode, 240)
        rc, stdout, _ = self.executor.run_tool("arjun", args, timeout=timeout)
        if rc in (0, None) and stdout:
            params = re.findall(r"Found:\s*(.+)", stdout)
            if params:
                self.results.add_data("hidden_params", params)
                self._add_finding(
                    f"Hidden Parameters Discovered ({len(params)})", "info",
                    f"Arjun discovered hidden parameters: {', '.join(params[:10])}",
                    evidence=stdout[:500], tool="arjun",
                )
