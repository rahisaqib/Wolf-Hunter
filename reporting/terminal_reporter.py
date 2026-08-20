#!/usr/bin/env python3
"""
Wolf Hunter - Terminal Reporter
Renders the full scan results directly in the terminal (Kali-style) using rich.

This is the primary output for Wolf Hunter. The HTML report is opt-in
(--html-report); this terminal report is always shown at the end of a scan.

Every section guards its data with defaults and wraps risky rendering in
try/except so a missing/oddly-shaped key can never crash the report.
"""

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.markup import escape as _rich_escape
from rich import box

console = Console()

# Severity ordering + color styles (mirrors config.SEVERITY_COLORS).
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SEV_STYLE = {
    "critical": "bold red",
    "high":     "red",
    "medium":   "yellow",
    "low":      "cyan",
    "info":     "dim white",
}

# Marker styling used by the chain exploiter step log.
_MARKER_STYLE = {"✓": "green", "○": "yellow", "✗": "red"}

# Port numbers considered high-risk when exposed (mirrors port_scanner.HIGH_RISK_PORTS).
_HIGH_RISK_PORTS = {
    21, 22, 23, 25, 110, 111, 135, 139, 143, 445, 512, 513, 514, 1433, 1521,
    2049, 2375, 2376, 3306, 3389, 5432, 5900, 5984, 6379, 6443, 8080,
    9200, 9300, 11211, 27017, 27018,
}

# When a findings list is enormous, cap detailed rows to keep the terminal usable.
_MAX_DETAIL_ROWS = 200


class TerminalReporter:
    """Render a comprehensive Wolf Hunter scan report to the terminal."""

    def __init__(self, config, result_store):
        self.config = config or {}
        self.results = result_store

    # ──────────────────────────────────────────────────────────────
    def render(self):
        """Render the full terminal report. Never raises."""
        try:
            console.print()
            console.rule("[bold red]🐺 WOLF HUNTER — SCAN REPORT[/]", style="red")
        except Exception:
            pass

        self._render_header()
        self._render_severity_summary()
        self._render_findings_table()
        self._render_vulnerable_targets()
        self._render_attack_chains()
        self._render_chain_exploitation()
        self._render_command_tally()
        self._render_footer()

    # ──────────────────────────────────────────────────────────────
    def _get(self, key, default=None):
        """Safe accessor over the result store's get_data."""
        try:
            return self.results.get_data(key, default)
        except Exception:
            return default

    def _stats(self):
        try:
            return self.results.get_statistics() or {}
        except Exception:
            return {}

    def _findings(self):
        try:
            return list(self.results.get_all_findings() or [])
        except Exception:
            return []

    # ──────────────────────────────────────────────────────────────
    def _render_header(self):
        """Header panel: target, mode, duration, overall risk score + rating."""
        try:
            target_info = self.config.get("target_info", {}) or {}
            target = target_info.get("url") or self.config.get("target", "") or "(unknown)"
            mode = str(self.config.get("scan_mode", "standard")).upper()

            stats = self._stats()
            duration = stats.get("scan_duration", "N/A")

            overall_risk = self._get("overall_risk", None)
            if overall_risk is None:
                overall_risk = stats.get("risk_score", 0)
            rating = self._get("risk_rating", None) or self._rating_from_score(overall_risk)

            risk_style = self._risk_style(overall_risk)

            body = (
                f"[bold]Target:[/]       {target}\n"
                f"[bold]Scan Mode:[/]    {mode}\n"
                f"[bold]Duration:[/]     {duration}\n"
                f"[bold]Overall Risk:[/] [{risk_style}]{overall_risk}/100 ({rating})[/]"
            )
            console.print(Panel(
                body,
                title="[bold cyan]Scan Overview[/]",
                border_style=risk_style,
                box=box.ROUNDED,
                padding=(1, 2),
            ))
        except Exception as e:
            console.print(f"  [yellow]⚠ Could not render header: {e}[/]")

    # ──────────────────────────────────────────────────────────────
    def _render_severity_summary(self):
        """Findings-by-severity summary table."""
        try:
            counts = self._severity_counts()
            table = Table(
                title="📊  Findings by Severity",
                box=box.ROUNDED,
                border_style="green",
                show_lines=False,
            )
            table.add_column("Severity", style="bold", min_width=12)
            table.add_column("Count", justify="center", min_width=8)

            total = 0
            for sev in ("critical", "high", "medium", "low", "info"):
                c = counts.get(sev, 0)
                total += c
                table.add_row(f"[{_SEV_STYLE[sev]}]{sev.upper()}[/]", str(c))
            table.add_row("[bold white]TOTAL[/]", f"[bold]{total}[/]")

            console.print(table)
        except Exception as e:
            console.print(f"  [yellow]⚠ Could not render severity summary: {e}[/]")

    # ──────────────────────────────────────────────────────────────
    def _render_findings_table(self):
        """Detailed findings table, sorted critical → info, color-coded."""
        try:
            findings = self._findings()
            if not findings:
                console.print("\n  [dim]No findings recorded.[/]\n")
                return

            findings = sorted(
                findings,
                key=lambda f: _SEV_ORDER.get((f.get("severity") or "info").lower(), 5),
            )

            table = Table(
                title=f"🔎  Detailed Findings ({len(findings)})",
                box=box.ROUNDED,
                border_style="cyan",
                show_lines=False,
            )
            table.add_column("Severity", min_width=10)
            table.add_column("Title", overflow="fold", max_width=60)
            table.add_column("Endpoint", overflow="fold", max_width=45, style="dim")
            table.add_column("Tool", min_width=10)

            shown = findings[:_MAX_DETAIL_ROWS]
            for f in shown:
                sev = (f.get("severity") or "info").lower()
                style = _SEV_STYLE.get(sev, "white")
                title = str(f.get("title", "") or "")
                endpoint = str(f.get("endpoint", "") or "")
                tool = str(f.get("tool_used") or f.get("module") or "")
                table.add_row(
                    f"[{style}]{sev.upper()}[/]",
                    title,
                    endpoint,
                    tool,
                )

            console.print(table)

            hidden = len(findings) - len(shown)
            if hidden > 0:
                # Break down the hidden tail by (mostly low/info) severity for context.
                tail = findings[_MAX_DETAIL_ROWS:]
                tail_counts = {}
                for f in tail:
                    s = (f.get("severity") or "info").lower()
                    tail_counts[s] = tail_counts.get(s, 0) + 1
                breakdown = ", ".join(
                    f"{tail_counts[s]} {s}" for s in ("critical", "high", "medium", "low", "info")
                    if tail_counts.get(s)
                )
                console.print(f"  [dim]… +{hidden} more findings not shown ({breakdown}).[/]")
        except Exception as e:
            console.print(f"  [yellow]⚠ Could not render findings table: {e}[/]")

    # ──────────────────────────────────────────────────────────────
    def _render_attack_chains(self):
        """Attack Chains section from attack_chains / confirmed_chains / vuln_chains."""
        try:
            chains = self._get("attack_chains", []) or []
            if not chains:
                chains = self._get("confirmed_chains", []) or []
            if not chains:
                # Legacy fallback (VulnChainAnalyzer output).
                chains = self._get("vuln_chains", []) or []
            if not chains:
                return

            table = Table(
                title=f"⛓  Attack Chains ({len(chains)})",
                box=box.ROUNDED,
                border_style="magenta",
                show_lines=False,
            )
            table.add_column("Chain ID", min_width=8)
            table.add_column("Title", overflow="fold", max_width=55)
            table.add_column("Severity", min_width=9)
            table.add_column("Conf.", justify="center", min_width=6)
            table.add_column("Steps", justify="center", min_width=6)

            for c in chains:
                if not isinstance(c, dict):
                    continue
                cid = str(c.get("chain_id", "") or "")
                title = str(c.get("title", "") or "")
                sev = str(c.get("severity") or c.get("combined_severity") or "info").lower()
                style = _SEV_STYLE.get(sev, "white")
                conf = c.get("confidence", None)
                conf_str = f"{conf:.0%}" if isinstance(conf, (int, float)) else "—"
                steps = c.get("step_details") or c.get("steps") or []
                step_count = len(steps) if isinstance(steps, (list, tuple)) else 0
                table.add_row(
                    cid,
                    title,
                    f"[{style}]{sev.upper()}[/]",
                    conf_str,
                    str(step_count),
                )

            console.print(table)

            # Detailed step-by-step exploitation path (WHERE + HOW) per chain.
            for c in chains[:10]:
                if isinstance(c, dict):
                    self._render_single_chain_path(c)
        except Exception as e:
            console.print(f"  [yellow]⚠ Could not render attack chains: {e}[/]")

    # ──────────────────────────────────────────────────────────────
    def _render_single_chain_path(self, c):
        """Render one attack chain as a step-by-step path with vulnerable URLs, params & CVEs."""
        try:
            steps = c.get("step_details") or c.get("steps") or []
            if not isinstance(steps, (list, tuple)) or not steps:
                return
            cid = str(c.get("chain_id", "") or "")
            title = str(c.get("title", "") or "")
            sev = str(c.get("severity") or c.get("combined_severity") or "info").lower()
            style = _SEV_STYLE.get(sev, "white")

            lines = []
            for i, s in enumerate(steps, 1):
                if not isinstance(s, dict):
                    lines.append(f"  [bold]{i}.[/] {self._esc(str(s))}")
                    continue
                st = (s.get("severity") or "info").lower()
                sstyle = _SEV_STYLE.get(st, "white")
                stitle = self._esc(str(s.get("title") or "step"))
                endpoint = self._esc(str(s.get("endpoint") or s.get("asset") or ""))
                param = self._esc(str(s.get("parameter") or ""))
                method = self._esc(str(s.get("method") or ""))
                cve = self._esc(str(s.get("cve_id") or ""))

                loc = ""
                if endpoint:
                    loc = f"  →  [{sstyle}]{(method + ' ') if method else ''}{endpoint}[/]"
                extra = []
                if param:
                    extra.append(f"param=[yellow]{param}[/]")
                if cve:
                    extra.append(f"[bold red]{cve}[/]")
                extra_s = ("  (" + ", ".join(extra) + ")") if extra else ""

                if i > 1:
                    lines.append("      [dim]↓[/]")
                lines.append(f"  [bold]{i}.[/] [{sstyle}]{st.upper():8}[/] {stitle}{loc}{extra_s}")

            body = "\n".join(lines)
            narrative = str(c.get("attack_narrative") or "")
            root = str(c.get("root_cause") or "")
            if narrative:
                body += f"\n\n  [dim]Narrative:[/] {self._esc(narrative.splitlines()[0])}"
            if root:
                body += f"\n  [dim]Root cause:[/] {self._esc(root)}"

            console.print(Panel(
                body,
                title=f"[{style}]⛓  {cid}: {self._esc(title)}  [{sev.upper()}][/]",
                border_style="red" if sev in ("critical", "high") else "magenta",
                box=box.ROUNDED,
                padding=(0, 2),
            ))
        except Exception as e:
            console.print(f"  [yellow]⚠ Could not render chain path: {e}[/]")

    # ──────────────────────────────────────────────────────────────
    def _render_vulnerable_targets(self):
        """Red section: every vulnerable URL/endpoint + open ports discovered."""
        try:
            findings = self._findings()

            # Highest-severity vulnerability per unique endpoint (skip info-only / no endpoint).
            seen = {}
            for f in findings:
                sev = (f.get("severity") or "info").lower()
                if sev == "info":
                    continue
                endpoint = str(f.get("endpoint") or "").strip()
                if not endpoint:
                    continue
                cur = seen.get(endpoint)
                if cur is None or _SEV_ORDER.get(sev, 5) < _SEV_ORDER.get(cur["sev"], 5):
                    seen[endpoint] = {
                        "sev": sev,
                        "title": str(f.get("title") or ""),
                        "param": str(f.get("parameter") or ""),
                        "method": str(f.get("method") or ""),
                    }

            if seen:
                table = Table(
                    title=f"🎯  Vulnerable Endpoints / URLs ({len(seen)})",
                    box=box.ROUNDED,
                    border_style="red",
                    show_lines=False,
                )
                table.add_column("Severity", min_width=10)
                table.add_column("Vulnerable URL / Endpoint", overflow="fold", max_width=52)
                table.add_column("Param", overflow="fold", max_width=16, style="yellow")
                table.add_column("Issue", overflow="fold", max_width=42)

                ordered = sorted(seen.items(), key=lambda kv: _SEV_ORDER.get(kv[1]["sev"], 5))
                for endpoint, info in ordered:
                    style = _SEV_STYLE.get(info["sev"], "white")
                    disp = f"{info['method']} {endpoint}" if info["method"] else endpoint
                    table.add_row(
                        f"[{style}]{info['sev'].upper()}[/]",
                        f"[{style}]{self._esc(disp)}[/]",
                        self._esc(info["param"]) or "—",
                        self._esc(info["title"]),
                    )
                console.print(table)
            else:
                console.print("\n  [dim]No vulnerable endpoints with a resolvable URL were recorded.[/]")

            # Open ports discovered by the port scanner (high-risk ports highlighted red).
            open_ports = self._get("open_ports", []) or []
            if isinstance(open_ports, (list, tuple)) and open_ports:
                ptable = Table(
                    title=f"🔌  Open Ports ({len(open_ports)})",
                    box=box.ROUNDED,
                    border_style="red",
                    show_lines=False,
                )
                ptable.add_column("Port", min_width=8)
                ptable.add_column("Proto", min_width=6)
                ptable.add_column("Service", min_width=12)
                ptable.add_column("Version", overflow="fold", style="dim")
                for p in open_ports:
                    if not isinstance(p, dict):
                        continue
                    port = p.get("port", "")
                    try:
                        high = int(port) in _HIGH_RISK_PORTS
                    except (TypeError, ValueError):
                        high = False
                    pstyle = "bold red" if high else "cyan"
                    ptable.add_row(
                        f"[{pstyle}]{port}[/]",
                        self._esc(str(p.get("protocol", ""))),
                        self._esc(str(p.get("service", ""))),
                        self._esc(str(p.get("version", ""))),
                    )
                console.print(ptable)
        except Exception as e:
            console.print(f"  [yellow]⚠ Could not render vulnerable targets: {e}[/]")

    # ──────────────────────────────────────────────────────────────
    def _render_chain_exploitation(self):
        """Chain Exploitation results — the real exploitation summary."""
        try:
            exec_results = self._get("chain_exploitation", []) or []
            if not exec_results:
                return

            table = Table(
                title=f"💀  Chain Exploitation Results ({len(exec_results)})",
                box=box.ROUNDED,
                border_style="red",
                show_lines=True,
            )
            table.add_column("Chain", overflow="fold", max_width=45)
            table.add_column("Status", min_width=12)
            table.add_column("Steps", justify="center", min_width=8)
            table.add_column("Step markers", overflow="fold", max_width=40)

            for e in exec_results:
                if not isinstance(e, dict):
                    continue
                title = str(e.get("title", "") or e.get("chain_id", "") or "")
                status = str(e.get("status", "") or "UNKNOWN")
                executed = e.get("steps_executed", 0)
                total = e.get("steps_total", 0)
                status_style = self._exec_status_style(status)

                markers = ""
                step_log = e.get("step_log") or []
                if isinstance(step_log, (list, tuple)):
                    parts = []
                    for s in step_log:
                        if not isinstance(s, dict):
                            continue
                        m = s.get("marker", "?")
                        mstyle = _MARKER_STYLE.get(m, "white")
                        parts.append(f"[{mstyle}]{m}[/]")
                    markers = " ".join(parts)

                table.add_row(
                    title,
                    f"[{status_style}]{status}[/]",
                    f"{executed}/{total}",
                    markers or "—",
                )

            console.print(table)
        except Exception as e:
            console.print(f"  [yellow]⚠ Could not render chain exploitation: {e}[/]")

    # ──────────────────────────────────────────────────────────────
    def _render_command_tally(self):
        """Executed commands tally + the last few commands."""
        try:
            cmd_log = self._get("command_log", []) or []
            count = len(cmd_log) if isinstance(cmd_log, (list, tuple)) else 0
            console.print(f"\n  [bold cyan]⚙ Executed {count} external commands this scan[/]")

            if isinstance(cmd_log, (list, tuple)) and count:
                last = list(cmd_log)[-5:]
                for entry in last:
                    if isinstance(entry, dict):
                        cmd = entry.get("command") or entry.get("tool") or ""
                    else:
                        cmd = str(entry)
                    cmd = str(cmd)
                    if len(cmd) > 100:
                        cmd = cmd[:100] + "…"
                    console.print(f"    [dim]$ {cmd}[/]")
        except Exception as e:
            console.print(f"  [yellow]⚠ Could not render command tally: {e}[/]")

    # ──────────────────────────────────────────────────────────────
    def _render_footer(self):
        """Footer: where JSON results were saved."""
        try:
            output_dir = self.config.get("output_dir", "") or "."
            json_path = output_dir.rstrip("/") + "/results.json"
            console.print()
            console.print(Panel(
                f"[bold]JSON results:[/] [underline]{json_path}[/]\n"
                "[dim]HTML report is off by default — re-run with --html-report to also generate it.[/]",
                title="[bold green]Report Saved[/]",
                border_style="green",
                box=box.ROUNDED,
                padding=(0, 2),
            ))
        except Exception as e:
            console.print(f"  [yellow]⚠ Could not render footer: {e}[/]")

    # ──────────────────────────────────────────────────────────────
    # Helpers
    # ──────────────────────────────────────────────────────────────
    def _severity_counts(self):
        """Prefer statistics.by_severity; fall back to tallying findings."""
        stats = self._stats()
        by_sev = stats.get("by_severity") if isinstance(stats, dict) else None
        if isinstance(by_sev, dict) and by_sev:
            return {k: by_sev.get(k, 0) for k in ("critical", "high", "medium", "low", "info")}

        counts = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
        for f in self._findings():
            sev = (f.get("severity") or "info").lower()
            if sev in counts:
                counts[sev] += 1
        return counts

    @staticmethod
    def _rating_from_score(score):
        try:
            s = int(score)
        except (TypeError, ValueError):
            return "UNKNOWN"
        if s >= 80:
            return "CRITICAL"
        if s >= 60:
            return "HIGH"
        if s >= 40:
            return "MEDIUM"
        if s >= 20:
            return "LOW"
        return "MINIMAL"

    @staticmethod
    def _risk_style(score):
        try:
            s = int(score)
        except (TypeError, ValueError):
            return "cyan"
        if s >= 60:
            return "bold red"
        if s >= 30:
            return "yellow"
        return "green"

    @staticmethod
    def _exec_status_style(status):
        s = (status or "").upper()
        if s.startswith("COMPLETED"):
            return "green"
        if s.startswith("BROKEN") or "ERROR" in s:
            return "red"
        return "yellow"

    @staticmethod
    def _esc(text):
        """Escape rich markup in dynamic strings (URLs, titles) so [..] can't break rendering."""
        try:
            return _rich_escape(str(text))
        except Exception:
            return str(text)
