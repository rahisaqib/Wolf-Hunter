#!/usr/bin/env python3
"""
Wolf Hunter - Endpoint Discovery Module
Directory/path enumeration using gobuster, ffuf, dirb, feroxbuster, katana.
"""

import re
import os
from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()


class EndpointDiscovery:
    """Discover directories, files, and endpoints on the target."""

    def __init__(self, target, config, result_store, tool_executor):
        self.target = target
        self.config = config
        self.results = result_store
        self.executor = tool_executor
        self.findings = []
        self.target_info = config.get("target_info", {})
        self.url = self.target_info.get("url", target)
        self.discovered = set()
        # Grey-box: reuse the authenticated session's cookies/headers so the
        # brute-forcers reach logged-in-only paths. Empty in black-box mode.
        self._auth_args = self._build_auth_args()

    # ──────────────────────────────────────────────────────────────
    def _pick_session(self):
        """Return the best authenticated session (admin>user>first) or None."""
        sessions = self.config.get("auth_sessions", {}) or {}
        # Ignore the always-present unauthenticated session for auth extraction.
        for name in ("admin", "user"):
            if name in sessions:
                return sessions[name]
        for name, sess in sessions.items():
            if name != "unauthenticated":
                return sess
        return None

    def _build_auth_args(self):
        """Build shared -H header args (Cookie + Authorization) from the auth session.

        Only active in grey-box mode with an authenticated session. All of
        gobuster/ffuf/dirb/feroxbuster/katana accept repeated '-H "Name: Value"'.
        """
        if (self.config.get("testing_mode") or "").lower() != "greybox":
            return []
        sess = self._pick_session()
        if sess is None:
            return []
        args = []
        try:
            auth_hdr = sess.headers.get("Authorization")
            if not auth_hdr and getattr(sess, "auth", None):
                # requests HTTPBasicAuth tuple -> build the header ourselves.
                import base64
                u, p = sess.auth
                auth_hdr = "Basic " + base64.b64encode(f"{u}:{p}".encode()).decode()
            if auth_hdr:
                args += ["-H", f"Authorization: {auth_hdr}"]
            cookie_str = "; ".join(f"{c.name}={c.value}" for c in sess.cookies)
            if cookie_str:
                args += ["-H", f"Cookie: {cookie_str}"]
        except Exception:
            return []
        if args:
            console.print("  [green]🔑 Grey-box: brute-forcers will use the authenticated "
                          "session (cookies/token) to reach logged-in-only paths.[/]")
        return args

    def run(self):
        console.print(Panel("[bold cyan]📂 Running Endpoint Discovery[/]", border_style="cyan"))
        wordlist = self._get_wordlist()
        if not wordlist:
            console.print("  [yellow]⚠ No wordlist available, using built-in list[/]")
            wordlist = self._create_fallback_wordlist()

        self._run_gobuster(wordlist)
        self._run_ffuf(wordlist)
        self._run_dirb(wordlist)
        if self.config.get("scan_mode") == "deep" and self.executor.is_available("feroxbuster"):
            self._run_feroxbuster(wordlist)
        if self.executor.is_available("katana"):
            self._run_katana()

        # Add robots.txt and sitemap entries
        for entry in self.target_info.get("robots_entries", []):
            if entry.startswith("Disallow:") or entry.startswith("Allow:"):
                path = entry.split(":", 1)[-1].strip()
                if path and path != "/":
                    self.discovered.add(path)
        for surl in self.target_info.get("sitemap_urls", []):
            self.discovered.add(surl)

        categorized = self._categorize_endpoints()
        self.results.add_data("endpoints", categorized)
        self.results.add_data("all_paths", list(self.discovered))

        self._generate_findings(categorized)
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ Endpoint discovery complete: {len(self.discovered)} path(s), {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="", tool="", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "EndpointDiscovery", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint, "timestamp": datetime.now().isoformat(),
        })

    def _get_wordlist(self):
        wl = self.config.get("wordlists", {}).get("dirs")
        if wl and os.path.exists(wl):
            return wl
        for path in ["/usr/share/wordlists/dirb/common.txt",
                      "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
                      "/usr/share/seclists/Discovery/Web-Content/common.txt"]:
            if os.path.exists(path):
                return path
        return None

    def _create_fallback_wordlist(self):
        words = [
            "admin", "login", "dashboard", "api", "uploads", "backup", "config",
            ".env", ".git", "wp-admin", "wp-content", "wp-login.php", "administrator",
            "phpinfo.php", "robots.txt", "sitemap.xml", ".htaccess", "web.config",
            "server-status", "test", "dev", "staging", "old", "tmp", "private",
            "panel", "console", "debug", "v1", "v2", "graphql", "swagger",
            "api-docs", "phpmyadmin", "adminer", "xmlrpc.php", "feed", "search",
            "user", "users", "account", "register", "signup", "logout", "forgot",
            "password", "token", "cgi-bin", "includes", "assets", "static",
            "download", "upload", "data", "sql", "db", "install", "setup",
        ]
        script_dir = os.path.dirname(os.path.abspath(__file__))
        fallback_path = os.path.join(script_dir, "..", "wordlists", "common_dirs.txt")
        if os.path.exists(fallback_path):
            return fallback_path
        tmp_path = "/tmp/wh_wordlist.txt"
        with open(tmp_path, "w") as f:
            f.write("\n".join(words))
        return tmp_path

    def _run_gobuster(self, wordlist):
        if not self.executor.is_available("gobuster"):
            return
        # Advanced gobuster: hunt files with a broad extension list, expanded status
        # codes (blacklist disabled via -b ""), 50 threads, follow redirects (-r),
        # match wildcard responses (--wildcard), and skip TLS verification (-k).
        args = [
            "dir", "-u", self.url, "-w", wordlist,
            "-x", "php,asp,aspx,jsp,html,js,json,txt,bak,old,zip,config",
            "-s", "200,204,301,302,307,401,403,405,500", "-b", "",
            "-t", "50", "-r", "--wildcard", "-k", "-q", "--no-error",
        ]
        args += self._auth_args
        rc, stdout, _ = self.executor.run_tool("gobuster", args, timeout=500)
        if rc in (0, 1, None) and stdout:
            for line in stdout.splitlines():
                match = re.search(r"(/\S+)", line)
                if match:
                    self.discovered.add(match.group(1))

    def _run_ffuf(self, wordlist):
        if not self.executor.is_available("ffuf"):
            return
        mode = self.config.get("scan_mode", "standard")
        fuzz_url = self.url.rstrip("/") + "/FUZZ"
        # Advanced ffuf: auto-calibration (-ac) to filter noise, match all status
        # codes while filtering 404 (-mc all -fc 404), extension fuzzing (-e), 50
        # threads, follow redirects (-r). Recursion added for standard/deep. -s kept.
        args = [
            "-u", fuzz_url, "-w", wordlist,
            "-e", ".php,.html,.js,.json,.txt,.bak",
            "-mc", "all", "-fc", "404", "-ac",
            "-t", "50", "-r", "-s",
        ]
        if mode in ("standard", "deep"):
            args.extend(["-recursion", "-recursion-depth", "2"])
        args += self._auth_args
        ffuf_timeout = 500 if mode == "deep" else 350
        rc, stdout, _ = self.executor.run_tool("ffuf", args, timeout=ffuf_timeout)
        if rc in (0, None) and stdout:
            for line in stdout.splitlines():
                path = line.strip()
                if path and not path.startswith("[") and not path.startswith("::"):
                    self.discovered.add("/" + path.lstrip("/"))

    def _run_dirb(self, wordlist):
        if not self.executor.is_available("dirb"):
            return
        # Advanced dirb: -X extension list, -a custom user-agent, -w keep going on
        # warnings (don't stop). -S (silent) and -r (non-recursive listing) kept.
        args = [
            self.url, wordlist,
            "-X", ".php,.asp,.aspx,.jsp,.html,.js,.json,.txt,.bak,.old,.zip",
            "-a", "Mozilla/5.0 (WolfHunter)",
            "-w", "-S", "-r",
        ]
        args += self._auth_args
        rc, stdout, _ = self.executor.run_tool("dirb", args, timeout=400)
        if rc in (0, None) and stdout:
            for line in stdout.splitlines():
                if "==> DIRECTORY:" in line or "+ http" in line:
                    url_match = re.search(r"(https?://\S+)", line)
                    if url_match:
                        found_url = url_match.group(1)
                        path = found_url.replace(self.url, "")
                        if path:
                            self.discovered.add(path)

    def _run_feroxbuster(self, wordlist):
        if not self.executor.is_available("feroxbuster"):
            return
        mode = self.config.get("scan_mode", "standard")
        # Advanced feroxbuster: extension collection (-x), recursion depth scaled by
        # mode (deep 3 / standard 2), filter 404s (-C 404), auto-tune throttling on
        # rate limits (--auto-tune), follow redirects (-r), threads scaled by mode.
        depth = "3" if mode == "deep" else "2"
        threads = "50" if mode == "deep" else "30"
        args = [
            "-u", self.url, "-w", wordlist,
            "-x", "php,html,js,json,txt,bak",
            "--depth", depth, "-C", "404", "--auto-tune", "-r",
            "-t", threads, "-q", "--no-state",
        ]
        args += self._auth_args
        rc, stdout, _ = self.executor.run_tool("feroxbuster", args, timeout=700)
        if rc in (0, None) and stdout:
            for line in stdout.splitlines():
                match = re.search(r"\d+\s+\S+\s+\S+\s+(https?://\S+)", line)
                if match:
                    path = match.group(1).replace(self.url, "")
                    if path:
                        self.discovered.add(path)

    def _run_katana(self):
        mode = self.config.get("scan_mode", "standard")
        # Advanced katana: crawl depth scaled by mode (quick 2 / standard 3 / deep 5),
        # -jsl jsluice endpoint extraction, -kf all parses robots.txt & sitemap,
        # -aff auto form-fill, -fx extract endpoints, -c/-p concurrency. -silent -jc kept.
        depth = "2" if mode == "quick" else ("5" if mode == "deep" else "3")
        args = [
            "-u", self.url, "-d", depth,
            "-jsl", "-kf", "all", "-aff", "-fx",
            "-c", "20", "-p", "10",
            "-silent", "-jc",
        ]
        args += self._auth_args
        katana_timeout = 400 if mode == "deep" else 250
        rc, stdout, _ = self.executor.run_tool("katana", args, timeout=katana_timeout)
        if rc in (0, None) and stdout:
            for line in stdout.splitlines():
                line = line.strip()
                if line.startswith("http"):
                    path = line.replace(self.url, "")
                    if path:
                        self.discovered.add(path)

    def _categorize_endpoints(self):
        categories = {
            "admin_panels": [], "login_pages": [], "api_endpoints": [],
            "file_uploads": [], "config_files": [], "backup_files": [],
            "interesting_files": [], "directories": [], "all": list(self.discovered),
        }
        admin_kw = ["admin", "dashboard", "cpanel", "wp-admin", "manager", "panel", "console", "control"]
        login_kw = ["login", "signin", "sign-in", "auth", "account", "sso", "oauth", "register", "signup"]
        api_kw = ["/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/rest/", "/swagger", "/openapi", "/api-docs"]
        upload_kw = ["upload", "file", "attach", "media"]
        config_ext = [".env", ".config", ".htaccess", ".htpasswd", "web.config", "wp-config", ".git", ".svn", "phpinfo"]
        backup_ext = [".bak", ".old", ".backup", ".sql", ".zip", ".tar", ".gz", ".rar", ".dump", ".swp", "~"]

        for path in self.discovered:
            pl = path.lower()
            if any(k in pl for k in admin_kw):
                categories["admin_panels"].append(path)
            if any(k in pl for k in login_kw):
                categories["login_pages"].append(path)
            if any(k in pl for k in api_kw):
                categories["api_endpoints"].append(path)
            if any(k in pl for k in upload_kw):
                categories["file_uploads"].append(path)
            if any(k in pl for k in config_ext):
                categories["config_files"].append(path)
            if any(pl.endswith(k) for k in backup_ext):
                categories["backup_files"].append(path)
            if pl.endswith("/"):
                categories["directories"].append(path)

        # Display summary
        table = Table(title=f"Endpoints Discovered ({len(self.discovered)})", show_lines=False, border_style="cyan")
        table.add_column("Category", style="bold cyan")
        table.add_column("Count", justify="center")
        for cat, items in categories.items():
            if cat != "all" and items:
                table.add_row(cat.replace("_", " ").title(), str(len(items)))
        console.print(table)

        return categories

    def _generate_findings(self, categories):
        if categories["config_files"]:
            for cf in categories["config_files"]:
                self._add_finding(
                    f"Sensitive Configuration File Exposed: {cf}", "high",
                    f"A configuration file was found accessible at {cf}. This may contain credentials or internal settings.",
                    evidence=f"Path: {cf}", endpoint=self.url + cf,
                    remediation="Restrict access to configuration files via web server rules.",
                    owasp="A05:2021 - Security Misconfiguration", tool="gobuster/ffuf", cvss=7.5,
                )
        if categories["backup_files"]:
            for bf in categories["backup_files"]:
                self._add_finding(
                    f"Backup File Accessible: {bf}", "high",
                    f"A backup file was found at {bf}. Backup files may contain source code or database dumps.",
                    evidence=f"Path: {bf}", endpoint=self.url + bf,
                    remediation="Remove backup files from web-accessible directories.",
                    owasp="A05:2021 - Security Misconfiguration", tool="gobuster/ffuf", cvss=7.0,
                )
        if categories["admin_panels"]:
            self._add_finding(
                f"Admin Panel(s) Discovered ({len(categories['admin_panels'])})", "medium",
                "Administrative interfaces were found. These are common targets for brute force attacks.",
                evidence="\n".join(categories["admin_panels"][:10]),
                remediation="Restrict admin panel access by IP, add MFA, use strong credentials.",
                owasp="A07:2021 - Identification & Authentication Failures",
                tool="gobuster/ffuf", cvss=5.0,
            )
        if categories["login_pages"]:
            self.results.add_data("login_pages", categories["login_pages"])
            self._add_finding(
                f"Login Page(s) Discovered ({len(categories['login_pages'])})", "info",
                "Login pages were found and will be tested for authentication weaknesses.",
                evidence="\n".join(categories["login_pages"][:10]),
                tool="gobuster/ffuf",
            )
        if categories["api_endpoints"]:
            self._add_finding(
                f"API Endpoint(s) Discovered ({len(categories['api_endpoints'])})", "info",
                "API endpoints were found and will be tested for security issues.",
                evidence="\n".join(categories["api_endpoints"][:10]),
                tool="gobuster/ffuf",
            )
