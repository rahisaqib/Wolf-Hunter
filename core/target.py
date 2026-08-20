#!/usr/bin/env python3
"""
Wolf Hunter - Target Analyzer
Target validation, analysis, static/dynamic detection, and fingerprinting.
"""

import re
import socket
import requests
from urllib.parse import urlparse
from rich.console import Console

console = Console()


class TargetAnalyzer:
    """Analyze and fingerprint the target web application."""

    def __init__(self, target_input, config, tool_executor):
        self.target_input = target_input.strip()
        self.config = config
        self.executor = tool_executor

    def analyze(self):
        """Full target analysis. Returns target_info dict."""
        console.print("[bold cyan]  Analyzing target...[/]")

        info = {
            "original": self.target_input,
            "url": "",
            "ip": "",
            "hostname": "",
            "port": 80,
            "scheme": "http",
            "is_https": False,
            "is_ip": False,
            "is_dynamic": False,
            "is_static": True,
            "is_api": False,
            "is_spa": False,
            "has_login": False,
            "has_forms": False,
            "has_api": False,
            "injectable_surface": False,
            "login_urls": [],
            "admin_urls": [],
            "api_endpoints": [],
            "content_type": "",
            "technologies": [],
            "cms": None,
            "server": "",
            "powered_by": "",
            "robots_entries": [],
            "sitemap_urls": [],
            "response_headers": {},
            "reachable": False,
            "profile": {"type": "Unknown", "summary": "", "signals": []},
        }

        # Normalize input
        target = self.target_input
        if not target.startswith(("http://", "https://")):
            target = "http://" + target
        parsed = urlparse(target)

        info["scheme"] = parsed.scheme
        info["is_https"] = parsed.scheme == "https"
        info["port"] = parsed.port or (443 if info["is_https"] else 80)
        info["hostname"] = parsed.hostname or ""
        info["url"] = target.rstrip("/")

        # Check if it's an IP
        try:
            socket.inet_aton(info["hostname"])
            info["is_ip"] = True
            info["ip"] = info["hostname"]
        except socket.error:
            info["is_ip"] = False
            # Resolve hostname
            try:
                info["ip"] = socket.gethostbyname(info["hostname"])
                console.print(f"  [dim]  Resolved {info['hostname']} → {info['ip']}[/]")
            except socket.gaierror:
                console.print(f"  [yellow]  ⚠ Could not resolve hostname: {info['hostname']}[/]")
                info["ip"] = ""

        # HTTP request to check reachability and gather headers
        try:
            resp = requests.get(info["url"], timeout=15, verify=False, allow_redirects=True,
                                headers={"User-Agent": "WolfHunter/1.0 SecurityScanner"})
            info["reachable"] = True
            info["response_headers"] = dict(resp.headers)

            # Server header
            info["server"] = resp.headers.get("Server", "")
            info["powered_by"] = resp.headers.get("X-Powered-By", "")

            # Detect technologies from headers
            self._detect_from_headers(info, resp)

            # Detect from HTML body
            self._detect_from_body(info, resp.text)

            # Detect static vs dynamic
            self._detect_site_type(info, resp)

            # Build the high-level "what kind of site is this" profile
            self._build_profile(info, resp)

            # Actively probe the structure (login/admin/API endpoints) and refine
            self._probe_structure(info)

            console.print(f"  [green]  ✓ Target is reachable (HTTP {resp.status_code})[/]")

        except requests.exceptions.SSLError:
            # Try without SSL verification or fall back to HTTP
            console.print("  [yellow]  ⚠ SSL error, trying HTTP...[/]")
            try:
                alt_url = info["url"].replace("https://", "http://")
                resp = requests.get(alt_url, timeout=15, allow_redirects=True,
                                    headers={"User-Agent": "WolfHunter/1.0"})
                info["reachable"] = True
                info["url"] = alt_url
                info["is_https"] = False
                info["scheme"] = "http"
                info["response_headers"] = dict(resp.headers)
                info["server"] = resp.headers.get("Server", "")
                info["powered_by"] = resp.headers.get("X-Powered-By", "")
                self._detect_from_headers(info, resp)
                self._detect_from_body(info, resp.text)
                self._detect_site_type(info, resp)
                self._build_profile(info, resp)
                self._probe_structure(info)
            except Exception:
                info["reachable"] = False
                console.print("  [red]  ✗ Target is not reachable[/]")

        except requests.exceptions.ConnectionError:
            info["reachable"] = False
            console.print("  [red]  ✗ Target is not reachable (connection refused)[/]")

        except requests.exceptions.Timeout:
            info["reachable"] = False
            console.print("  [red]  ✗ Target is not reachable (timeout)[/]")

        except Exception as e:
            info["reachable"] = False
            console.print(f"  [red]  ✗ Error reaching target: {e}[/]")

        # Try to fetch robots.txt
        self._fetch_robots(info)

        # Try to fetch sitemap.xml
        self._fetch_sitemap(info)

        # Store in config
        self.config["target_info"] = info
        self.config["target"] = info["url"]

        return info

    def _detect_from_headers(self, info, resp):
        """Detect technologies from HTTP headers."""
        headers = resp.headers

        if "X-Powered-By" in headers:
            pb = headers["X-Powered-By"]
            if "PHP" in pb:
                info["technologies"].append(f"PHP ({pb})")
            elif "ASP" in pb:
                info["technologies"].append(f"ASP.NET ({pb})")
            elif "Express" in pb:
                info["technologies"].append("Node.js/Express")
            else:
                info["technologies"].append(pb)

        server = headers.get("Server", "")
        if "Apache" in server:
            info["technologies"].append(f"Apache ({server})")
        elif "nginx" in server.lower():
            info["technologies"].append(f"Nginx ({server})")
        elif "IIS" in server:
            info["technologies"].append(f"IIS ({server})")
        elif "LiteSpeed" in server:
            info["technologies"].append(f"LiteSpeed ({server})")

        if "X-AspNet-Version" in headers:
            info["technologies"].append(f"ASP.NET {headers['X-AspNet-Version']}")
        if "X-Drupal-Cache" in headers:
            info["technologies"].append("Drupal")
            info["cms"] = "Drupal"
        if headers.get("X-Generator", "").lower().startswith("drupal"):
            info["cms"] = "Drupal"
        if headers.get("X-Generator", "").lower().startswith("wordpress"):
            info["cms"] = "WordPress"

        if "Set-Cookie" in headers:
            cookies = headers["Set-Cookie"].lower()
            if "phpsessid" in cookies:
                if "PHP" not in str(info["technologies"]):
                    info["technologies"].append("PHP")
            if "jsessionid" in cookies:
                info["technologies"].append("Java/JSP")
            if "asp.net_sessionid" in cookies:
                info["technologies"].append("ASP.NET")

    def _detect_from_body(self, info, body):
        """Detect technologies and CMS from HTML body."""
        body_lower = body.lower()

        # CMS detection
        if "/wp-content/" in body or "/wp-includes/" in body or "wp-json" in body:
            info["cms"] = "WordPress"
            if "WordPress" not in str(info["technologies"]):
                info["technologies"].append("WordPress")

        if "/media/jui/" in body or "Joomla" in body or "/administrator/" in body_lower:
            info["cms"] = info["cms"] or "Joomla"
            if "Joomla" not in str(info["technologies"]):
                info["technologies"].append("Joomla")

        if "drupal.js" in body_lower or "Drupal.settings" in body:
            info["cms"] = info["cms"] or "Drupal"

        if "shopify" in body_lower:
            info["cms"] = info["cms"] or "Shopify"
            info["technologies"].append("Shopify")

        # JS frameworks
        if "react" in body_lower or "_react" in body or "reactDOM" in body:
            info["technologies"].append("React")
        if "angular" in body_lower or "ng-app" in body or "ng-controller" in body:
            info["technologies"].append("Angular")
        if "vue" in body_lower or "__vue__" in body or "v-bind" in body:
            info["technologies"].append("Vue.js")
        if "jquery" in body_lower:
            # Try to extract version
            jq_match = re.search(r'jquery[.-](\d+\.\d+\.\d+)', body_lower)
            if jq_match:
                info["technologies"].append(f"jQuery {jq_match.group(1)}")
            else:
                info["technologies"].append("jQuery")
        if "bootstrap" in body_lower:
            info["technologies"].append("Bootstrap")

        # Deduplicate
        info["technologies"] = list(dict.fromkeys(info["technologies"]))

    def _detect_site_type(self, info, resp):
        """Determine if site is static or dynamic."""
        dynamic_indicators = 0

        # Check headers
        if "Set-Cookie" in resp.headers:
            dynamic_indicators += 2
        if resp.headers.get("X-Powered-By"):
            dynamic_indicators += 2

        # Check body for forms, dynamic content
        body = resp.text.lower()
        if "<form" in body:
            dynamic_indicators += 2
        if "login" in body or "signin" in body:
            dynamic_indicators += 1
        if "csrf" in body or "_token" in body:
            dynamic_indicators += 2
        if "api" in body:
            dynamic_indicators += 1

        # Server-side tech
        if any(t in str(info["technologies"]).lower() for t in ["php", "asp", "jsp", "python", "ruby", "node"]):
            dynamic_indicators += 3

        # CMS = dynamic
        if info["cms"]:
            dynamic_indicators += 3

        info["is_dynamic"] = dynamic_indicators >= 3
        info["is_static"] = not info["is_dynamic"]

    def _build_profile(self, info, resp):
        """
        Classify *what kind of site* the target is and summarize *how it works*,
        so the scan planner can pick only the relevant tests. Sets the booleans
        is_api / is_spa / has_login / has_forms / content_type and a human
        readable info['profile'] = {type, summary, signals}.
        """
        headers = resp.headers
        body = resp.text or ""
        body_lower = body.lower()
        ctype = headers.get("Content-Type", "").lower()
        info["content_type"] = ctype
        techs = str(info.get("technologies", [])).lower()
        url_lower = (info.get("url") or "").lower()

        signals = []

        # ── Forms / login surface ──
        info["has_forms"] = "<form" in body_lower
        if info["has_forms"]:
            signals.append("HTML form(s) present")

        # ── Injectable surface: forms, query params, or parameterized links ──
        # (this is what SQLi / injection / fuzzing actually need to have targets)
        has_query = "=" in (urlparse(info.get("url") or "").query or "")
        param_link = bool(re.search(r'href=["\'][^"\']*\?[^"\']*=', body_lower))
        info["injectable_surface"] = bool(info["has_forms"] or has_query or param_link)
        login_markers = ["type=\"password\"", "type='password'", "name=\"password\"",
                         "login", "signin", "sign in", "log in"]
        info["has_login"] = any(m in body_lower for m in login_markers)
        if info["has_login"]:
            signals.append("login/authentication surface")

        # ── API detection ──
        looks_json = ctype.startswith("application/json") or ctype.startswith("application/") and "json" in ctype
        looks_xml_api = "application/xml" in ctype or "application/soap" in ctype
        trimmed = body.strip()
        body_is_json = trimmed[:1] in ("{", "[") and trimmed[-1:] in ("}", "]")
        api_path = any(p in url_lower for p in ("/api", "/v1", "/v2", "/graphql", "/rest", "wp-json"))
        graphql = "/graphql" in url_lower or "graphql" in body_lower
        info["is_api"] = bool(looks_json or looks_xml_api or (body_is_json and not info["has_forms"]) or api_path)
        if info["is_api"]:
            if graphql:
                signals.append("GraphQL API endpoint")
            elif looks_xml_api:
                signals.append("XML/SOAP API response")
            else:
                signals.append("JSON/REST API response")

        # ── Single Page App detection ──
        spa_frameworks = [t for t in ("react", "angular", "vue.js", "vue") if t in techs]
        tiny_body_root = ('id="root"' in body_lower or 'id="app"' in body_lower or 'ng-app' in body_lower)
        info["is_spa"] = bool(spa_frameworks and (tiny_body_root or len(body) < 4000))
        if info["is_spa"]:
            signals.append(f"Single-Page App ({', '.join(spa_frameworks) or 'JS framework'})")

        # ── Classify the primary type (most specific wins) ──
        cms = info.get("cms")
        if info["is_api"]:
            ptype = "API service"
            summary = ("Machine-facing API (returns structured data, not HTML pages). "
                       "Testing focuses on API auth, access control, and injection "
                       "(SQL/NoSQL/command) — UI attacks like XSS/CSRF are largely N/A.")
        elif cms:
            ptype = f"{cms} CMS site"
            summary = (f"Content-managed site built on {cms}. Testing prioritizes "
                       f"{cms}-specific vulnerability scanning, outdated plugins/themes, "
                       "known CVEs, and the login/admin surface.")
        elif info["is_spa"]:
            ptype = "Single-Page Application"
            summary = ("JavaScript front-end that talks to a backend API. Testing focuses on "
                       "discovering and probing the backing API endpoints, auth tokens, and "
                       "client-side issues.")
        elif info["has_login"] or info["has_forms"]:
            ptype = "Dynamic web application"
            summary = ("Interactive server-driven web app with forms/login. Full dynamic "
                       "testing applies: injection, XSS, CSRF, auth, access control, upload.")
        elif info["is_dynamic"]:
            ptype = "Dynamic website"
            summary = ("Server-rendered dynamic site. Dynamic tests apply, weighted toward "
                       "the detected server-side stack.")
        else:
            ptype = "Static website"
            summary = ("Appears to be static content (no forms, cookies, or server-side stack "
                       "detected). Dynamic attacks (injection/XSS/auth) are unlikely to apply; "
                       "testing focuses on TLS, headers, misconfig, and known-file exposure.")

        # Note the server stack in the summary signals.
        if info.get("server"):
            signals.append(f"server: {info['server']}")
        if info.get("technologies"):
            signals.append("tech: " + ", ".join(info["technologies"][:6]))

        info["profile"] = {"type": ptype, "summary": summary, "signals": signals}

    def _probe_structure(self, info):
        """
        Actively probe the site's structure so the planner tests only what exists:
          • login / admin pages  → gate Auth, Access-Control, Brute-Force
          • API endpoints        → gate API testing
        Each probe is a short GET; everything is best-effort and never fatal.
        Findings are OR-merged into the target profile.
        """
        base = info.get("url")
        if not base or not info.get("reachable"):
            return

        guard = self.config.get("scope_guard")

        def _get(path):
            if guard:
                try:
                    guard.throttle()
                except Exception:
                    pass
            try:
                return requests.get(base + path, timeout=8, verify=False,
                                    allow_redirects=True,
                                    headers={"User-Agent": "WolfHunter/1.0 SecurityScanner"})
            except Exception:
                return None

        login_paths = [
            "/login", "/signin", "/sign-in", "/admin", "/administrator",
            "/wp-login.php", "/wp-admin/", "/user/login", "/account/login",
            "/auth/login", "/users/sign_in",
        ]
        api_paths = [
            "/api", "/api/v1", "/api/v2", "/graphql", "/wp-json",
            "/swagger.json", "/openapi.json", "/api/swagger.json",
            "/v2/api-docs", "/api-docs", "/.well-known/openapi",
        ]

        login_urls, admin_urls, api_endpoints = [], [], []

        # ── Login / admin pages ──
        for p in login_paths:
            r = _get(p)
            if r is None or r.status_code >= 400:
                continue
            b = (r.text or "").lower()
            has_pw = ('type="password"' in b or "type='password'" in b or 'name="password"' in b)
            has_login_form = "<form" in b and ("login" in b or "sign in" in b or "log in" in b)
            if has_pw or has_login_form:
                full = base + p
                login_urls.append(full)
                if any(a in p for a in ("admin", "administrator", "wp-login", "wp-admin")):
                    admin_urls.append(full)

        # ── API endpoints (require JSON/XML or swagger/openapi/graphql evidence) ──
        for p in api_paths:
            r = _get(p)
            if r is None or r.status_code == 404:
                continue
            ct = r.headers.get("Content-Type", "").lower()
            head = (r.text or "")[:2000].lower()
            looks_api = (
                "json" in ct or "xml" in ct
                or "swagger" in head or "openapi" in head
                or ('"data"' in head and "graphql" in p)
                or (p == "/graphql" and r.status_code in (200, 400, 405))
            )
            # 401/403 with an API content-type still proves the endpoint EXISTS.
            if looks_api:
                api_endpoints.append(base + p)

        # ── Merge results into the profile (OR-in; probe only adds evidence) ──
        info["login_urls"] = login_urls
        info["admin_urls"] = admin_urls
        info["api_endpoints"] = api_endpoints
        if login_urls:
            info["has_login"] = True
        if api_endpoints:
            info["has_api"] = True

        # If probing upgraded the surface, reflect it in the human profile.
        signals = info.get("profile", {}).get("signals", [])
        if login_urls:
            signals.append("login page: " + login_urls[0].replace(base, "") or "/login")
        if admin_urls:
            signals.append("admin panel: " + admin_urls[0].replace(base, ""))
        if api_endpoints:
            shown = ", ".join(u.replace(base, "") for u in api_endpoints[:4])
            signals.append(f"API endpoint(s): {shown}")
        if info.get("profile"):
            info["profile"]["signals"] = signals

        # A previously "static"/"dynamic" classification becomes an app/API when
        # a real login or API surface is discovered by probing.
        prof = info.get("profile", {})
        if api_endpoints and prof.get("type") in ("Static website", "Dynamic website"):
            prof["type"] = "Web app with API"
            prof["summary"] = ("Discovered live API endpoint(s) in addition to the site. "
                               "Testing will include API auth, access control, and injection.")
        elif login_urls and prof.get("type") in ("Static website", "Dynamic website"):
            prof["type"] = "Dynamic web application"
            prof["summary"] = ("Discovered a login/authentication surface. Full dynamic testing "
                               "applies: auth, access control, injection, and session security.")

        if login_urls or api_endpoints:
            console.print(
                f"  [dim]  Structure probe: "
                f"{len(login_urls)} login, {len(admin_urls)} admin, "
                f"{len(api_endpoints)} API endpoint(s) found[/]"
            )

    def _fetch_robots(self, info):
        """Fetch and parse robots.txt."""
        try:
            resp = requests.get(f"{info['url']}/robots.txt", timeout=10, verify=False,
                                headers={"User-Agent": "WolfHunter/1.0"})
            if resp.status_code == 200 and "user-agent" in resp.text.lower():
                entries = []
                for line in resp.text.splitlines():
                    line = line.strip()
                    if line and not line.startswith("#"):
                        entries.append(line)
                info["robots_entries"] = entries
                console.print(f"  [dim]  Found robots.txt with {len(entries)} entries[/]")
        except Exception:
            pass

    def _fetch_sitemap(self, info):
        """Fetch and parse sitemap.xml."""
        try:
            resp = requests.get(f"{info['url']}/sitemap.xml", timeout=10, verify=False,
                                headers={"User-Agent": "WolfHunter/1.0"})
            if resp.status_code == 200 and "<url>" in resp.text.lower():
                urls = re.findall(r"<loc>(.*?)</loc>", resp.text, re.IGNORECASE)
                info["sitemap_urls"] = urls[:100]  # Cap at 100
                console.print(f"  [dim]  Found sitemap.xml with {len(urls)} URLs[/]")
        except Exception:
            pass
