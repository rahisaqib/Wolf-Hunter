#!/usr/bin/env python3
"""
Wolf Hunter - Access Control Tester (Multi-Role Diff)

Runs the same set of URLs as every authenticated role (and unauthenticated) and
diffs the results to surface the highest-value real-world bugs:
  * Broken Access Control (vertical): a privileged page reachable by a low/no-priv role.
  * IDOR (horizontal): manipulating a numeric object id returns another user's resource.

Non-destructive: GET requests only (the login POST is handled by SessionManager).
Requires config["auth_sessions"] (role_name -> requests.Session). If only the
'unauthenticated' role exists, multi-role testing is skipped gracefully.
"""

import re
from datetime import datetime
from urllib.parse import urljoin, urlparse
from rich.console import Console
from rich.panel import Panel

console = Console()

_PRIVILEGED_HINTS = ("admin", "dashboard", "manage", "account", "settings",
                     "internal", "config", "console", "staff", "moderator")
_ID_RE = re.compile(r"(?:(\bid=)|/)(\d{1,9})(?=$|[/?&])")
_ERROR_HINTS = ("not found", "404", "403", "forbidden", "unauthorized",
                "access denied", "login", "sign in")


class AccessControlTester:
    """Multi-role access-control and IDOR testing."""

    def __init__(self, target, config, result_store, tool_executor):
        self.target = target
        self.config = config
        self.results = result_store
        self.executor = tool_executor
        self.findings = []
        self.target_info = config.get("target_info", {})
        self.url = self.target_info.get("url", target)
        self.host = urlparse(self.url).netloc
        self.sessions = config.get("auth_sessions", {}) or {}

    # ──────────────────────────────────────────────────────────────
    def run(self):
        console.print(Panel("[bold cyan]🔐 Running Access Control / IDOR Testing (multi-role)[/]",
                            border_style="cyan"))

        authed_roles = [r for r in self.sessions if r != "unauthenticated"]
        if not authed_roles:
            console.print("  [dim yellow]⚠ Multi-role access-control testing skipped "
                          "(no authenticated roles configured). Use --auth-config or "
                          "--login-url/--username/--password.[/]")
            return self.findings

        urls = self._candidate_urls()
        if not urls:
            console.print("  [dim]No candidate URLs found to test.[/]")
            return self.findings

        console.print(f"  [cyan]Testing {len(urls)} URL(s) across roles: "
                      f"{', '.join(self.sessions.keys())}[/]")

        for u in urls:
            try:
                self._test_url_across_roles(u)
            except Exception as e:
                console.print(f"  [yellow]⚠ Error testing {u}: {e}[/]")

        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ Access control testing complete: "
                      f"{len(self.findings)} finding(s)[/]")
        return self.findings

    # ──────────────────────────────────────────────────────────────
    def _candidate_urls(self):
        """Prefer discovered endpoints; fall back to a light same-host crawl."""
        urls = []
        endpoints = self.results.get_data("endpoints", {}) or {}
        if isinstance(endpoints, dict):
            for key in ("admin_panels", "login_pages", "api_endpoints",
                        "config_files", "interesting_files", "all"):
                for e in endpoints.get(key, []) or []:
                    full = e if str(e).startswith("http") else urljoin(self.url, str(e))
                    urls.append(full)

        if not urls:
            urls = self._light_crawl()

        # De-dupe, keep same host only, cap the list.
        seen, out = set(), []
        for u in urls:
            if urlparse(u).netloc and urlparse(u).netloc != self.host:
                continue
            if u not in seen:
                seen.add(u)
                out.append(u)
            if len(out) >= 40:
                break
        return out

    def _light_crawl(self):
        """Grab same-host links from the base page (best effort)."""
        found = [self.url]
        try:
            from bs4 import BeautifulSoup
            sess = self.sessions.get("unauthenticated")
            r = sess.get(self.url, timeout=15)
            soup = BeautifulSoup(r.text, "html.parser")
            for a in soup.find_all("a", href=True):
                full = urljoin(self.url, a["href"])
                if urlparse(full).netloc == self.host:
                    found.append(full.split("#")[0])
        except Exception:
            pass
        return found

    # ──────────────────────────────────────────────────────────────
    def _fetch(self, session, url):
        try:
            r = session.get(url, timeout=12, allow_redirects=False)
            return (r.status_code, len(r.content or b""), r.text or "")
        except Exception:
            return (None, 0, "")

    def _looks_like_error(self, text):
        low = text[:2000].lower()
        return any(h in low for h in _ERROR_HINTS)

    def _is_privileged_path(self, url):
        low = url.lower()
        return any(h in low for h in _PRIVILEGED_HINTS)

    # ──────────────────────────────────────────────────────────────
    def _test_url_across_roles(self, url):
        results = {}
        for role, sess in self.sessions.items():
            results[role] = self._fetch(sess, url)

        evidence = "\n".join(
            f"  {role:>16}: HTTP {r[0]}  ({r[1]} bytes)"
            for role, r in results.items()
        )

        # ── Vertical broken access control ──
        if self._is_privileged_path(url):
            unauth = results.get("unauthenticated", (None, 0, ""))
            if unauth[0] == 200 and not self._looks_like_error(unauth[2]):
                self._add_finding(
                    f"Broken Access Control: privileged page exposed to unauthenticated users",
                    "high",
                    f"The privileged-looking resource {url} returns HTTP 200 to an "
                    f"unauthenticated session, indicating missing server-side access control.",
                    evidence=f"URL: {url}\n{evidence}",
                    remediation="Enforce authentication AND authorization checks server-side for "
                                "every privileged route; never rely on hidden links or client-side checks.",
                    privilege_required="admin", authentication_required=True,
                    endpoint=url,
                )
                return

            # Low-priv role reaching an admin-looking page that should be admin-only
            for role, r in results.items():
                if role in ("unauthenticated",):
                    continue
                if "admin" in url.lower() and role.lower() not in ("admin", "administrator") \
                        and r[0] == 200 and not self._looks_like_error(r[2]):
                    self._add_finding(
                        f"Broken Access Control: admin resource reachable by role '{role}'",
                        "high",
                        f"Role '{role}' (non-admin) can access {url} (HTTP 200), a privilege "
                        f"escalation / vertical access-control failure.",
                        evidence=f"URL: {url}\n{evidence}",
                        remediation="Verify the user's role/permissions server-side before serving "
                                    "admin functionality.",
                        privilege_required="admin", authentication_required=True,
                        endpoint=url,
                    )
                    return

        # ── IDOR (horizontal) ──
        self._test_idor(url, results, evidence)

    # ──────────────────────────────────────────────────────────────
    def _test_idor(self, url, base_results, base_evidence):
        m = _ID_RE.search(url)
        if not m:
            return
        # pick a low-privilege authenticated role if available, else any authed role
        role = next((r for r in self.sessions if r not in ("unauthenticated", "admin", "administrator")),
                    None) or next((r for r in self.sessions if r != "unauthenticated"), None)
        if not role:
            return
        sess = self.sessions[role]

        orig_id = int(m.group(2))
        orig = self._fetch(sess, url)
        if orig[0] != 200:
            return

        for delta in (-1, 1):
            new_id = orig_id + delta
            if new_id < 0:
                continue
            new_url = url[:m.start(2)] + str(new_id) + url[m.end(2):]
            alt = self._fetch(sess, new_url)
            # A different, valid, non-error resource of materially different size = likely IDOR
            if alt[0] == 200 and not self._looks_like_error(alt[2]) and abs(alt[1] - orig[1]) > 30:
                self._add_finding(
                    f"Potential IDOR: object id manipulation returns another resource",
                    "high",
                    f"As role '{role}', changing the object id in {url} (id={orig_id}) to "
                    f"{new_id} returned a different valid resource, suggesting missing "
                    f"object-level authorization (IDOR).",
                    evidence=f"Original: {url} -> HTTP {orig[0]} ({orig[1]} bytes)\n"
                             f"Modified: {new_url} -> HTTP {alt[0]} ({alt[1]} bytes)",
                    remediation="Enforce per-object ownership/authorization checks server-side; "
                                "do not rely on unguessable ids. Consider indirect reference maps.",
                    privilege_required="user", authentication_required=True,
                    endpoint=url,
                )
                return

    # ──────────────────────────────────────────────────────────────
    def _add_finding(self, title, severity, description, evidence="", remediation="",
                     owasp="A01:2021 - Broken Access Control", tool="Access Control Tester",
                     endpoint="", cvss=7.5, cve="",
                     privilege_required="none", authentication_required=False):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "AccessControlTester", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url,
            "authentication_required": authentication_required,
            "privilege_required": privilege_required,
            "timestamp": datetime.now().isoformat(),
        })
