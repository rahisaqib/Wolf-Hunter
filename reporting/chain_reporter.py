#!/usr/bin/env python3
"""
Wolf Hunter - Chain Reporter
Vulnerability chain visualization for terminal and HTML reports.
"""

from rich.console import Console
from rich.table import Table

console = Console()


class ChainReporter:
    """Generate vulnerability chain visualizations."""

    def generate_ascii_chain(self, chain):
        """Create ASCII art chain visualization."""
        steps = chain.get("steps", [])
        if not steps:
            return ""
        parts = []
        for i, step in enumerate(steps):
            title = step.get("title", "Unknown")[:40]
            sev = step.get("severity", "info").upper()
            parts.append(f"[{sev}] {title}")
        chain_str = " → ".join(parts)
        impact = f"\n  ⚡ Combined Impact: {chain.get('combined_severity', 'unknown').upper()} (CVSS: {chain.get('combined_cvss', 0):.1f})"
        return chain_str + impact

    def generate_html_chain(self, chain):
        """Create HTML chain visualization."""
        steps = chain.get("steps", [])
        severity_colors = {
            "critical": "#dc3545", "high": "#fd7e14",
            "medium": "#ffc107", "low": "#0dcaf0", "info": "#6c757d"
        }

        html = '<div class="chain-viz">'
        for i, step in enumerate(steps):
            title = step.get("title", "Unknown")
            sev = step.get("severity", "info")
            color = severity_colors.get(sev, "#6c757d")
            html += f'<span class="chain-step" style="border-color:{color};color:{color}">{title}</span>'
            if i < len(steps) - 1:
                html += '<span class="chain-arrow">→</span>'

        combined_sev = chain.get("combined_severity", "unknown")
        combined_color = severity_colors.get(combined_sev, "#fff")
        html += f'<div class="chain-impact" style="color:{combined_color}">⚡ {combined_sev.upper()} (CVSS: {chain.get("combined_cvss", 0):.1f})</div>'
        html += '</div>'
        return html

    def generate_narrative(self, chain):
        """Generate human-readable attack narrative."""
        return chain.get("attack_narrative", "No narrative available.")

    def format_chain_summary(self, chains):
        """Display Rich table with all chains."""
        if not chains:
            return

        table = Table(title="⚡ Vulnerability Chains", show_lines=True, border_style="red")
        table.add_column("#", justify="center", min_width=3)
        table.add_column("Chain", style="bold", min_width=40)
        table.add_column("Steps", justify="center")
        table.add_column("Severity", justify="center")
        table.add_column("CVSS", justify="center")

        sev_colors = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "blue", "info": "dim"}
        for i, chain in enumerate(chains, 1):
            sev = chain.get("combined_severity", "info")
            table.add_row(
                str(i), chain.get("title", ""),
                str(len(chain.get("steps", []))),
                f"[{sev_colors.get(sev, 'white')}]{sev.upper()}[/]",
                f"{chain.get('combined_cvss', 0):.1f}",
            )
        console.print(table)
