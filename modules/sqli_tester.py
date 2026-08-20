#!/usr/bin/env python3
"""
Wolf Hunter - SQL Injection Tester Module
SQLi detection via sqlmap, commix, and manual payload testing.
"""

import re
import requests
from datetime import datetime
from urllib.parse import urlparse, parse_qs, urlencode
from rich.console import Console
from rich.panel import Panel

console = Console()

SQL_ERROR_PATTERNS = [
    r"you have an error in your sql syntax",
    r"warning.*mysql_",
    r"unclosed quotation mark",
    r"quoted string not properly terminated",
    r"microsoft ole db provider for sql server",
    r"ora-\d{5}",
    r"pg_query\(\)",
    r"sqlite3\.operationalerror",
    r"sqlstate\[",
    r"syntax error.*at line",
    r"unexpected end of sql command",
    r"mysql_fetch",
    r"mysql_num_rows",
    r"supplied argument is not a valid mysql",
    r"postgresql.*error",
    r"unterminated string literal",
]


class SQLiTester:
    """SQL Injection testing using sqlmap, commix, and manual payloads."""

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
        console.print(Panel("[bold cyan]💉 Running SQL Injection Testing[/]", border_style="cyan"))
        injection_points = self._find_injection_points()
        if injection_points:
            self._manual_sqli_check(injection_points)
        # sqlmap always gets a turn — with concrete points if we have them, or by
        # crawling/parsing forms itself when we don't.
        self._run_sqlmap(injection_points)
        self._run_commix()
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ SQLi testing complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="A03:2021 - Injection", tool="", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "SQLiTester", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url, "timestamp": datetime.now().isoformat(),
        })

    def _find_injection_points(self):
        """Gather URLs with parameters and form actions."""
        points = []

        # URLs with parameters from discovered endpoints
        all_paths = self.results.get_data("all_paths", [])
        for path in all_paths:
            full_url = path if path.startswith("http") else self.url + path
            if "?" in full_url:
                points.append({"url": full_url, "type": "url"})

        # Forms
        forms = self.results.get_data("forms", [])
        for form in forms:
            if form.get("inputs"):
                points.append({"url": form["action"], "type": "form", "method": form["method"], "inputs": form["inputs"]})

        # Also test the main URL with common parameters
        for param in ["id", "page", "user", "search", "q", "cat", "item", "product"]:
            points.append({"url": f"{self.url}?{param}=1", "type": "url"})

        console.print(f"  [dim]Found {len(points)} injection points to test[/]")
        return points[:30]  # Limit

    def _manual_sqli_check(self, points):
        """Test basic SQL injection payloads manually."""
        sqli_payloads = ["'", '"', "' OR '1'='1", "1 OR 1=1", "' OR 1=1--", "1' ORDER BY 1--",
                          "1 UNION SELECT NULL--", "'; DROP TABLE test;--"]

        for point in points[:15]:
            if point["type"] == "url":
                parsed = urlparse(point["url"])
                params = parse_qs(parsed.query)
                for param_name in params:
                    for payload in sqli_payloads[:4]:
                        test_params = {k: v[0] if isinstance(v, list) else v for k, v in params.items()}
                        test_params[param_name] = payload
                        test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(test_params)}"
                        try:
                            resp = self.session.get(test_url, timeout=10)
                            body = resp.text.lower()
                            for pattern in SQL_ERROR_PATTERNS:
                                if re.search(pattern, body, re.IGNORECASE):
                                    self._add_finding(
                                        f"SQL Injection Detected: {param_name}", "critical",
                                        f"SQL error triggered with payload '{payload}' on parameter '{param_name}'.",
                                        evidence=f"URL: {test_url}\nPayload: {payload}\nSQL Error pattern matched: {pattern}",
                                        remediation="Use parameterized queries (prepared statements). Never concatenate user input into SQL.",
                                        tool="manual", endpoint=test_url, cvss=9.0,
                                    )
                                    return  # Found one, sqlmap will do the rest
                        except Exception:
                            continue

    def _sqlmap_base_args(self, mode):
        """Common sqlmap flags tuned to the scan mode."""
        args = [
            "--batch", "--random-agent",
            "--threads", "10" if mode == "deep" else "5",
            "--level", "5" if mode == "deep" else "3",
            "--risk", "3" if mode == "deep" else "2",
            "--timeout", "30", "--retries", "1",
        ]
        # Tamper scripts to bypass WAFs / basic input filtering. Scaled by mode.
        if mode == "standard":
            args.extend(["--tamper", "space2comment,between"])
        elif mode == "deep":
            args.extend(["--tamper", "space2comment,between,charencode,randomcase,apostrophemask"])
        if mode == "quick":
            args.extend(["--technique", "BEU"])
        return args

    def _sqlmap_hit(self, stdout, endpoint, extra=""):
        """Record a confirmed sqlmap SQLi finding, parsing parameter/DBMS."""
        param = re.search(r"Parameter:\s*(.+)", stdout)
        db_type = re.search(r"back-end DBMS:\s*(.+)", stdout)
        self._add_finding(
            "SQL Injection Confirmed (sqlmap)", "critical",
            "sqlmap confirmed a SQL injection vulnerability.",
            evidence=(f"Parameter: {param.group(1).strip() if param else 'unknown'}\n"
                      f"Database: {db_type.group(1).strip() if db_type else 'unknown'}\n"
                      f"Endpoint: {endpoint}" + (f"\n{extra}" if extra else "")),
            remediation="Use parameterized queries (prepared statements). Validate and sanitize all user inputs.",
            tool="sqlmap", endpoint=endpoint, cvss=9.5,
        )

    def _run_sqlmap(self, points):
        """
        Run sqlmap against discovered injection points. Handles both URL-parameter
        and HTML-form targets. If no concrete parameterized target exists, let
        sqlmap crawl the site and parse forms on its own. On a confirmed hit in
        deep mode, enumerate schema/metadata (no data dump) for richer evidence.
        """
        if not self.executor.is_available("sqlmap"):
            console.print("  [dim yellow]⚠ sqlmap not installed — skipping sqlmap "
                          "(manual SQLi checks still ran)[/]")
            return

        mode = self.config.get("scan_mode", "standard")
        base = self._sqlmap_base_args(mode)
        max_tests = {"quick": 3, "standard": 8, "deep": 20}.get(mode, 8)
        tested = 0
        found = False

        for point in points:
            if tested >= max_tests:
                break

            if point["type"] == "url" and "?" in point["url"]:
                args = ["-u", point["url"]] + base
                endpoint = point["url"]
            elif point["type"] == "form" and point.get("inputs"):
                # Build a --data string from the form's inputs (sqlmap treats
                # --data as POST and fuzzes each field).
                data = "&".join(f"{name}=1" for name in point["inputs"])
                if not data:
                    continue
                args = ["-u", point["url"], "--data", data] + base
                endpoint = f"{point['url']} (form, {point.get('method', 'POST')})"
            else:
                continue

            rc, stdout, _ = self.executor.run_tool("sqlmap", args, timeout=180)
            tested += 1
            if rc in (0, None) and stdout and ("is vulnerable" in stdout.lower() or "injectable" in stdout.lower()):
                found = True
                self._sqlmap_hit(stdout, endpoint)
                if mode == "deep":
                    self._sqlmap_enumerate(args)

        # Nothing concrete tested, or nothing found → let sqlmap discover targets
        # itself by crawling the site and parsing any forms it encounters.
        if tested == 0 or not found:
            crawl_depth = {"quick": "1", "standard": "2", "deep": "3"}.get(mode, "2")
            args = (["-u", self.url] + base +
                    ["--forms", "--crawl", crawl_depth, "--crawl-exclude", "logout|signout"])
            console.print("  [dim]No confirmed injection yet — letting sqlmap crawl & parse forms...[/]")
            rc, stdout, _ = self.executor.run_tool("sqlmap", args, timeout=300)
            if rc in (0, None) and stdout and ("is vulnerable" in stdout.lower() or "injectable" in stdout.lower()):
                self._sqlmap_hit(stdout, self.url, extra="Discovered via sqlmap --forms --crawl")
                if mode == "deep":
                    self._sqlmap_enumerate(args)

    def _sqlmap_enumerate(self, prior_args):
        """
        On a confirmed hit (deep mode), enumerate SCHEMA/METADATA only for evidence:
        databases, tables, columns, current DB/user, DBA status, hostname, banner.

        SCHEMA/INFO ONLY — this intentionally NEVER runs --dump / --dump-all, so no
        row-level data is ever extracted.
        """
        try:
            # Databases (structure)
            args = list(prior_args) + ["--dbs"]
            rc, stdout, _ = self.executor.run_tool("sqlmap", args, timeout=180)
            if rc in (0, None) and stdout and "available databases" in stdout.lower():
                dbs = re.findall(r"\[\*\]\s*(.+)", stdout)
                if dbs:
                    self._add_finding(
                        "SQL Injection — Databases Enumerated (sqlmap)", "critical",
                        "sqlmap enumerated the back-end databases through the confirmed injection, "
                        "demonstrating real data exposure.",
                        evidence="Databases:\n" + "\n".join(f"  - {d.strip()}" for d in dbs[:25]),
                        remediation="Fix the injection (parameterized queries) and apply least-privilege "
                                    "on the DB account.",
                        tool="sqlmap", endpoint=self.url, cvss=9.8,
                    )

            # Schema/metadata enumeration (structure + privileges), NO data dump.
            schema_args = list(prior_args) + [
                "--tables", "--columns",
                "--current-db", "--current-user",
                "--is-dba", "--hostname", "--banner",
            ]
            rc2, stdout2, _ = self.executor.run_tool("sqlmap", schema_args, timeout=300)
            if rc2 in (0, None) and stdout2:
                banner = re.search(r"banner:\s*'([^']+)'", stdout2)
                cur_db = re.search(r"current database:\s*'([^']+)'", stdout2)
                cur_user = re.search(r"current user:\s*'([^']+)'", stdout2)
                is_dba = re.search(r"current user is DBA:\s*(\w+)", stdout2)
                hostname = re.search(r"hostname:\s*'([^']+)'", stdout2)
                tables = re.findall(r"\[\*\]\s*(.+)", stdout2)
                evidence_lines = []
                if banner:
                    evidence_lines.append(f"Banner: {banner.group(1)}")
                if cur_db:
                    evidence_lines.append(f"Current DB: {cur_db.group(1)}")
                if cur_user:
                    evidence_lines.append(f"Current user: {cur_user.group(1)}")
                if is_dba:
                    evidence_lines.append(f"Current user is DBA: {is_dba.group(1)}")
                if hostname:
                    evidence_lines.append(f"Hostname: {hostname.group(1)}")
                if tables:
                    evidence_lines.append("Tables/columns (structure):\n" +
                                          "\n".join(f"  - {t.strip()}" for t in tables[:40]))
                if evidence_lines:
                    self._add_finding(
                        "SQL Injection — Schema & Privileges Enumerated (sqlmap)", "critical",
                        "sqlmap enumerated database schema and privilege metadata (tables, columns, "
                        "current DB/user, DBA status, hostname, banner) through the confirmed "
                        "injection. No row-level data was dumped.",
                        evidence="\n".join(evidence_lines),
                        remediation="Fix the injection (parameterized queries) and apply least-privilege "
                                    "on the DB account; a non-DBA account limits blast radius.",
                        tool="sqlmap", endpoint=self.url, cvss=9.8,
                    )
        except Exception as e:
            console.print(f"  [dim yellow]⚠ sqlmap schema enumeration skipped: {e}[/]")

    def _run_commix(self):
        """Run commix for OS command injection testing."""
        if not self.executor.is_available("commix"):
            return
        args = ["-u", self.url, "--batch", "--all"]
        rc, stdout, _ = self.executor.run_tool("commix", args, timeout=180)
        if rc in (0, None) and stdout:
            if "is vulnerable" in stdout.lower() or "injectable" in stdout.lower():
                self._add_finding(
                    "Command Injection Detected (commix)", "critical",
                    "commix detected OS command injection vulnerability.",
                    evidence=stdout[:500],
                    remediation="Never pass user input to system commands. Use safe APIs instead of shell commands.",
                    tool="commix", cvss=9.8,
                )
