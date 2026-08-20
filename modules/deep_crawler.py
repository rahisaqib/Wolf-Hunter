#!/usr/bin/env python3
"""
Wolf Hunter - Deep Crawler & API/JS Discovery

Expands the attack surface that plain HTTP crawling misses:
  * Headless-browser crawl (Playwright) to render JS/SPAs and capture XHR/fetch
    calls — falls back to a requests + BeautifulSoup crawl when Playwright is absent.
  * JavaScript analysis: downloads linked .js files and extracts endpoints/paths
    and leaked secrets (API keys, tokens).
  * API discovery: OpenAPI/Swagger docs at common paths, and GraphQL introspection.

Everything is merged into the shared "endpoints" result (so access-control, fuzzing,
injection, etc. all benefit) and stored under "deep_discovery". Uses the authenticated
session from config["auth_sessions"] when available.
"""

import re
import json
from datetime import datetime
from urllib.parse import urljoin, urlparse
from rich.console import Console
from rich.panel import Panel

console = Console()

# Endpoints/paths referenced inside JS bundles
_JS_ENDPOINT_RE = re.compile(r"""["'`](/[a-zA-Z0-9_\-./]{2,}(?:\?[^"'`]*)?)["'`]""")
_ABS_URL_RE = re.compile(r"""["'`](https?://[^"'`\s]+)["'`]""")

# Common leaked-secret patterns (kept conservative to limit false positives)
_SECRET_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "Slack Token": r"xox[baprs]-[0-9A-Za-z\-]{10,}",
    "Stripe Key": r"sk_live_[0-9A-Za-z]{24,}",
    "JWT": r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
    "Generic API Key": r"(?i)(api[_-]?key|secret|token)\"?\s*[:=]\s*\"[0-9a-zA-Z\-_]{16,}\"",
    "Private Key Block": r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----",
}

_SWAGGER_PATHS = [
    "/swagger.json", "/openapi.json", "/v2/api-docs", "/v3/api-docs",
    "/api-docs", "/swagger/v1/swagger.json", "/api/swagger.json",
    "/openapi.yaml", "/swagger.yaml",
]
_GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/v1/graphql", "/query"]


class DeepCrawler:
    """Headless/JS-aware crawler + API discovery."""

    def __init__(self, target, config, result_store, tool_executor):
        self.target = target
        self.config = config
        self.results = result_store
        self.executor = tool_executor
        self.findings = []
        self.target_info = config.get("target_info", {})
        self.url = self.target_info.get("url", target)
        self.host = urlparse(self.url).netloc
        self.session = self._pick_session()
        self.discovered = {"urls": set(), "js_files": set(), "api_endpoints": set(),
                           "xhr": set(), "secrets": [], "api_specs": []}

    # ──────────────────────────────────────────────────────────────
    def _pick_session(self):
        sessions = self.config.get("auth_sessions", {}) or {}
        for name in ("admin", "user"):
            if name in sessions:
                return sessions[name]
        if sessions:
            return next(iter(sessions.values()))
        import requests
        s = requests.Session()
        s.verify = False
        s.headers.update({"User-Agent": "WolfHunter/1.0"})
        return s

    # ──────────────────────────────────────────────────────────────
    def run(self):
        console.print(Panel("[bold cyan]🕸  Running Deep Crawl & API/JS Discovery[/]",
                            border_style="cyan"))

        used_browser = self._headless_crawl()
        if not used_browser:
            console.print("  [dim]Playwright not available — using requests-based crawl.[/]")
            self._requests_crawl()

        self._analyze_js()
        self._discover_openapi()
        self._discover_graphql()

        self._merge_into_endpoints()
        self._record_findings()

        self.results.add_data("deep_discovery", {
            "urls": sorted(self.discovered["urls"]),
            "js_files": sorted(self.discovered["js_files"]),
            "api_endpoints": sorted(self.discovered["api_endpoints"]),
            "xhr": sorted(self.discovered["xhr"]),
            "api_specs": self.discovered["api_specs"],
            "secrets_found": len(self.discovered["secrets"]),
        })
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ Deep discovery complete: "
                      f"{len(self.discovered['urls'])} URLs, "
                      f"{len(self.discovered['api_endpoints'])} API endpoints, "
                      f"{len(self.discovered['js_files'])} JS files, "
                      f"{len(self.findings)} finding(s)[/]")
        return self.findings

    # ──────────────────────────────────────────────────────────────
    def _same_host(self, u):
        try:
            net = urlparse(u).netloc
            return (not net) or net == self.host
        except Exception:
            return False

    # ──────────────────────────────────────────────────────────────
    def _headless_crawl(self):
        """Render with Playwright and capture network calls. Returns True if used."""
        try:
            from playwright.sync_api import sync_playwright
        except Exception:
            return False

        console.print("  [cyan]Launching headless browser (Playwright)...[/]")
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
                ctx = browser.new_context(ignore_https_errors=True)
                # carry auth cookies from the requests session if present
                try:
                    cookies = []
                    for c in self.session.cookies:
                        cookies.append({"name": c.name, "value": c.value,
                                        "domain": c.domain or self.host, "path": c.path or "/"})
                    if cookies:
                        ctx.add_cookies(cookies)
                except Exception:
                    pass

                page = ctx.new_page()
                page.on("request", lambda r: self._record_request(r.url, r.resource_type))
                page.goto(self.url, wait_until="networkidle", timeout=30000)

                # Collect links, then visit a few same-host pages
                links = page.eval_on_selector_all(
                    "a[href]", "els => els.map(e => e.href)") or []
                to_visit = [l for l in links if self._same_host(l)][:15]
                for link in to_visit:
                    self.discovered["urls"].add(link.split("#")[0])
                    try:
                        page.goto(link, wait_until="networkidle", timeout=15000)
                    except Exception:
                        continue
                browser.close()
            return True
        except Exception as e:
            console.print(f"  [yellow]⚠ Headless crawl error ({e}); falling back.[/]")
            return False

    def _record_request(self, url, rtype):
        if not url:
            return
        if self._same_host(url):
            self.discovered["urls"].add(url.split("#")[0])
        if rtype in ("xhr", "fetch"):
            self.discovered["xhr"].add(url)
            self.discovered["api_endpoints"].add(url)
        if url.split("?")[0].endswith(".js"):
            self.discovered["js_files"].add(url)

    # ──────────────────────────────────────────────────────────────
    def _requests_crawl(self, max_pages=25):
        """BFS same-host crawl with requests + BeautifulSoup."""
        try:
            from bs4 import BeautifulSoup
        except Exception:
            console.print("  [yellow]⚠ BeautifulSoup unavailable; minimal crawl only.[/]")
            self.discovered["urls"].add(self.url)
            return

        seen, queue = set(), [self.url]
        while queue and len(seen) < max_pages:
            u = queue.pop(0)
            if u in seen:
                continue
            seen.add(u)
            self.discovered["urls"].add(u)
            try:
                r = self.session.get(u, timeout=12)
            except Exception:
                continue
            ctype = r.headers.get("Content-Type", "")
            if "html" not in ctype:
                continue
            soup = BeautifulSoup(r.text, "html.parser")
            for tag, attr in (("a", "href"), ("script", "src"),
                              ("link", "href"), ("form", "action")):
                for el in soup.find_all(tag):
                    val = el.get(attr)
                    if not val:
                        continue
                    full = urljoin(u, val)
                    if tag == "script" and full.split("?")[0].endswith(".js"):
                        self.discovered["js_files"].add(full)
                    if self._same_host(full):
                        full = full.split("#")[0]
                        if full not in seen:
                            queue.append(full)

    # ──────────────────────────────────────────────────────────────
    def _analyze_js(self):
        """Download JS files and extract endpoints + secrets."""
        js_files = list(self.discovered["js_files"])[:30]
        if js_files:
            console.print(f"  [cyan]Analyzing {len(js_files)} JavaScript file(s)...[/]")
        for js in js_files:
            try:
                r = self.session.get(js, timeout=12)
                body = r.text or ""
            except Exception:
                continue

            for m in _JS_ENDPOINT_RE.findall(body):
                if len(m) < 200:
                    self.discovered["api_endpoints"].add(urljoin(self.url, m))
            for m in _ABS_URL_RE.findall(body):
                if self._same_host(m):
                    self.discovered["api_endpoints"].add(m)

            for label, pat in _SECRET_PATTERNS.items():
                for match in re.findall(pat, body):
                    snippet = match if isinstance(match, str) else str(match)
                    self.discovered["secrets"].append({"type": label, "source": js,
                                                        "value": snippet[:60]})

    # ──────────────────────────────────────────────────────────────
    def _discover_openapi(self):
        """Look for exposed OpenAPI/Swagger specs and parse their paths."""
        for path in _SWAGGER_PATHS:
            url = urljoin(self.url, path)
            try:
                r = self.session.get(url, timeout=10)
            except Exception:
                continue
            if r.status_code != 200:
                continue
            spec = None
            try:
                spec = r.json()
            except Exception:
                if "swagger" in r.text.lower() or "openapi" in r.text.lower():
                    self.discovered["api_specs"].append(url)
                continue
            if isinstance(spec, dict) and ("swagger" in spec or "openapi" in spec or "paths" in spec):
                self.discovered["api_specs"].append(url)
                base = spec.get("basePath", "") or ""
                for p in (spec.get("paths", {}) or {}).keys():
                    self.discovered["api_endpoints"].add(urljoin(self.url, base + p))
                console.print(f"  [green]✓ OpenAPI/Swagger spec found: {url} "
                              f"({len(spec.get('paths', {}) or {})} paths)[/]")

    # ──────────────────────────────────────────────────────────────
    def _discover_graphql(self):
        """Attempt a read-only GraphQL introspection query."""
        q = {"query": "query{__schema{queryType{name} types{name kind}}}"}
        for path in _GRAPHQL_PATHS:
            url = urljoin(self.url, path)
            try:
                r = self.session.post(url, json=q, timeout=10)
            except Exception:
                continue
            if r.status_code == 200 and "__schema" in (r.text or ""):
                self.discovered["api_specs"].append(url + " (GraphQL introspection enabled)")
                self.discovered["api_endpoints"].add(url)
                console.print(f"  [green]✓ GraphQL endpoint with introspection: {url}[/]")
                self._add_finding(
                    "GraphQL Introspection Enabled", "medium",
                    f"The GraphQL endpoint {url} responds to introspection queries, exposing the "
                    f"full schema to attackers.",
                    evidence=f"POST {url} __schema query returned schema data.",
                    remediation="Disable introspection in production GraphQL deployments.",
                    owasp="A05:2021 - Security Misconfiguration", endpoint=url, cvss=5.3,
                )

    # ──────────────────────────────────────────────────────────────
    def _merge_into_endpoints(self):
        """Merge discoveries into the shared 'endpoints' result dict."""
        endpoints = self.results.get_data("endpoints", {}) or {}
        if not isinstance(endpoints, dict):
            endpoints = {}
        endpoints.setdefault("all", [])
        endpoints.setdefault("api_endpoints", [])

        def _add(bucket, items):
            existing = set(endpoints.get(bucket, []))
            for i in items:
                if i not in existing:
                    endpoints[bucket].append(i)
                    existing.add(i)

        _add("all", sorted(self.discovered["urls"] | self.discovered["api_endpoints"]))
        _add("api_endpoints", sorted(self.discovered["api_endpoints"]))
        self.results.add_data("endpoints", endpoints)

    # ──────────────────────────────────────────────────────────────
    def _record_findings(self):
        if self.discovered["secrets"]:
            ev = "\n".join(f"- {s['type']} in {s['source']}: {s['value']}..."
                           for s in self.discovered["secrets"][:15])
            self._add_finding(
                f"Secrets/Keys Exposed in Client-Side JavaScript "
                f"({len(self.discovered['secrets'])})",
                "high",
                "Sensitive credentials/keys were found embedded in client-side JavaScript, "
                "readable by any visitor.",
                evidence=ev,
                remediation="Never ship secrets to the client. Rotate exposed keys immediately and "
                            "move secrets server-side.",
                owasp="A02:2021 - Cryptographic Failures", cvss=8.2,
            )
        for spec in self.discovered["api_specs"]:
            self._add_finding(
                "Exposed API Documentation / Spec", "low",
                f"An API specification is publicly accessible at {spec}, revealing the API surface.",
                evidence=str(spec),
                remediation="Restrict access to API docs/specs in production or require authentication.",
                owasp="A05:2021 - Security Misconfiguration", endpoint=str(spec).split(" ")[0], cvss=3.5,
            )

    # ──────────────────────────────────────────────────────────────
    def _add_finding(self, title, severity, description, evidence="", remediation="",
                     owasp="", tool="Deep Crawler", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "DeepCrawler", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url,
            "timestamp": datetime.now().isoformat(),
        })
