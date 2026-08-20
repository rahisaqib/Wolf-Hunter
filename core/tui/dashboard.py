#!/usr/bin/env python3
"""
Wolf Hunter - Live TUI Dashboard
A lightweight, state-tracking scan dashboard. It records phase/module progress,
the live severity tally, and the most recent HTTP transcript entries, and renders
a compact "status board" panel at each phase boundary.

Design note: the scanner streams every executed command live to the terminal
(the user explicitly wants to watch commands as they run). A persistent
`rich.Live` region would fight with that streaming output, so by default the
dashboard renders a snapshot board between phases. Set config["tui_live"]=True to
opt into a persistent Live panel instead.
"""

import time
from datetime import timedelta

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

console = Console()

_SEV_STYLES = {
    "critical": "bold red", "high": "red", "medium": "yellow",
    "low": "blue", "info": "dim white",
}


class ScanDashboard:
    """Tracks live scan state and renders a status board."""

    def __init__(self, target, config, result_store, total_phases=12):
        self.target = target
        self.config = config
        self.results = result_store
        self.total_phases = total_phases
        self.start_time = time.time()

        self.current_phase = 0
        self.current_phase_name = ""
        self.current_module = ""
        self.completed_phases = 0
        self.completed_modules = 0
        # phase_num -> {"name", "modules_done", "modules_total", "status"}
        self.phases = {}

        self.enabled = bool(config.get("tui", True))
        self.live_mode = bool(config.get("tui_live", False))
        self._live = None

    # ── lifecycle ────────────────────────────────────────────────
    def start(self):
        if not (self.enabled and self.live_mode):
            return
        try:
            from rich.live import Live
            self._live = Live(self._render(), console=console,
                              refresh_per_second=4, transient=False)
            self._live.start()
        except Exception:
            self._live = None

    def stop(self):
        if self._live:
            try:
                self._live.update(self._render())
                self._live.stop()
            except Exception:
                pass
            self._live = None

    # ── state updates ────────────────────────────────────────────
    def start_phase(self, phase_num, phase_name, module_count):
        self.current_phase = phase_num
        self.current_phase_name = phase_name
        self.phases[phase_num] = {
            "name": phase_name, "modules_done": 0,
            "modules_total": module_count, "status": "running",
        }
        self._refresh()

    def start_module(self, module_label):
        self.current_module = module_label
        self._refresh()

    def finish_module(self, module_label):
        self.completed_modules += 1
        p = self.phases.get(self.current_phase)
        if p:
            p["modules_done"] += 1
        self._refresh()

    def finish_phase(self, phase_num):
        p = self.phases.get(phase_num)
        if p:
            p["status"] = "done"
        self.completed_phases += 1
        # In snapshot mode, print the board at each phase boundary.
        if self.enabled and not self.live_mode:
            console.print(self._render())
        self._refresh()

    def _refresh(self):
        if self._live:
            try:
                self._live.update(self._render())
            except Exception:
                pass

    # ── rendering ────────────────────────────────────────────────
    def _severity_line(self):
        try:
            stats = self.results.get_statistics()
            sev = stats.get("by_severity", {})
        except Exception:
            sev = {}
        t = Text()
        for name in ("critical", "high", "medium", "low", "info"):
            t.append(f" {sev.get(name, 0)} {name.title()} ", style=_SEV_STYLES[name])
        return t

    def _progress_table(self):
        table = Table.grid(padding=(0, 1))
        table.add_column(justify="right")
        table.add_column()
        for num in sorted(self.phases.keys(), key=lambda x: str(x)):
            p = self.phases[num]
            if p["status"] == "done":
                icon, style = "✓", "green"
            elif num == self.current_phase:
                icon, style = "▶", "bold cyan"
            else:
                icon, style = "•", "dim"
            bar = f"{p['modules_done']}/{p['modules_total']} modules"
            table.add_row(Text(f"{icon} P{num}", style=style),
                          Text(f"{p['name']}  [{bar}]", style=style))
        return table

    def _transcript_tail(self, n=5):
        try:
            from core.transcript import get_transcript
            entries = get_transcript()[-n:]
        except Exception:
            entries = []
        if not entries:
            return Text("  (no HTTP transcript entries yet)", style="dim")
        t = Text()
        for e in entries:
            status = e.get("status")
            scolor = "green" if str(status).startswith("2") else (
                "yellow" if str(status).startswith("3") else "red")
            t.append(f"  [{e.get('method','')}] ", style="cyan")
            t.append(f"{status} ", style=scolor)
            url = e.get("url", "")
            t.append(f"{url[:70]}\n", style="white")
        return t

    def _render(self):
        elapsed = str(timedelta(seconds=int(time.time() - self.start_time)))
        header = Text()
        header.append("🐺 Wolf Hunter — Live Dashboard\n", style="bold")
        header.append(f"Target: {self.target}\n", style="cyan")
        header.append(f"Elapsed: {elapsed}   Phases: {self.completed_phases}/{self.total_phases}"
                      f"   Modules run: {self.completed_modules}\n", style="dim")
        if self.current_module:
            header.append(f"Current: Phase {self.current_phase} · {self.current_module}\n",
                          style="bold cyan")

        sev = Text("Findings:", style="bold")
        body = Group(
            header,
            self._progress_table(),
            Text(""),
            sev, self._severity_line(),
            Text("\nRecent HTTP transcript:", style="bold"),
            self._transcript_tail(),
        )
        return Panel(body, title="[bold]📊 Scan Dashboard[/]", border_style="cyan")

    def render_board(self):
        """Explicitly print the current board (used for a final summary)."""
        if self.enabled:
            console.print(self._render())
