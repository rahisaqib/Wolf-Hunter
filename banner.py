#!/usr/bin/env python3
"""
Wolf Hunter - Banner & UI Components
ASCII art banner, disclaimer, and styled terminal output.
"""

import pyfiglet
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich.align import Align

console = Console()

WOLF_ART = r"""
                              .
                             / V\
                           / `  /
                          <<   |
                          /    |
                        /      |
                      /        |
                    /    \  \ /
                   (      ) | |
           ________|   _/_  | |
         <__________\______)\_)
"""

VERSION = "v1.0.0"
AUTHOR  = "Wolf Hunter Team"


def show_banner():
    """Display the Wolf Hunter ASCII banner."""
    title = pyfiglet.figlet_format("WOLF  HUNTER", font="slant")

    banner_text = Text()
    banner_text.append(title, style="bold cyan")
    banner_text.append(WOLF_ART, style="bold red")
    banner_text.append(f"\n  {VERSION}  |  {AUTHOR}", style="dim white")
    banner_text.append("\n  Full Web Application Security Testing Framework\n", style="bold yellow")

    panel = Panel(
        Align.center(banner_text),
        border_style="red",
        padding=(1, 4),
    )
    console.print(panel)


def show_disclaimer():
    """Display legal disclaimer and require user acceptance."""
    disclaimer = """
[bold red]⚠  LEGAL DISCLAIMER  ⚠[/bold red]

[white]Wolf Hunter is designed for [bold]AUTHORIZED SECURITY TESTING ONLY[/bold].

By using this tool, you confirm that:

  1. You have [bold]explicit written authorization[/bold] to test the target system.
  2. You are performing testing in compliance with all applicable laws.
  3. You accept full responsibility for any actions taken using this tool.
  4. Unauthorized access to computer systems is [bold red]ILLEGAL[/bold red].

[bold yellow]Misuse of this tool may violate local, state, national, and
international law. The developers assume no liability for misuse.[/bold yellow][/white]
"""
    console.print(Panel(disclaimer, title="[bold red]Legal Notice[/]", border_style="red"))

    while True:
        response = console.input("\n[bold yellow]  Type 'I AGREE' to accept and continue: [/]").strip()
        if response.upper() in ("I AGREE", "YES", "Y"):
            console.print("[green]  ✓ Disclaimer accepted. Proceeding...[/]\n")
            return True
        else:
            console.print("[red]  ✗ You must accept the disclaimer to use Wolf Hunter.[/]")


def show_target_info(target_info):
    """Display analyzed target information."""
    from rich.table import Table
    table = Table(title="🎯  Target Information", show_lines=True, border_style="cyan")
    table.add_column("Property", style="bold cyan", min_width=20)
    table.add_column("Value", style="white")

    table.add_row("Target",       target_info.get("original", "—"))
    table.add_row("URL",          target_info.get("url", "—"))
    table.add_row("IP Address",   target_info.get("ip", "—"))
    table.add_row("Hostname",     target_info.get("hostname", "—"))
    table.add_row("Port",         str(target_info.get("port", "—")))
    table.add_row("Scheme",       target_info.get("scheme", "—"))
    table.add_row("HTTPS",        "Yes" if target_info.get("is_https") else "No")
    table.add_row("Type",         "Dynamic" if target_info.get("is_dynamic") else "Static")
    table.add_row("Server",       target_info.get("server", "—"))
    table.add_row("Powered By",   target_info.get("powered_by", "—"))
    table.add_row("CMS",          target_info.get("cms", "None detected"))

    techs = target_info.get("technologies", [])
    table.add_row("Technologies", ", ".join(techs) if techs else "—")

    console.print(table)
    console.print()


def show_phase_banner(phase_num, phase_name, description=""):
    """Display a phase header."""
    console.print()
    console.print(Panel(
        f"[bold white]{description}[/]" if description else "",
        title=f"[bold cyan]Phase {phase_num}: {phase_name}[/]",
        border_style="cyan",
        padding=(0, 2),
    ))


def show_scan_summary(stats):
    """Display final scan summary with chain intelligence."""
    from rich.table import Table
    console.print()

    table = Table(title="📊  Scan Summary", show_lines=True, border_style="green")
    table.add_column("Severity", style="bold", min_width=12)
    table.add_column("Count", justify="center", min_width=8)

    sev_colors = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "blue", "info": "dim white"}
    total = 0
    for sev in ["critical", "high", "medium", "low", "info"]:
        count = stats.get("by_severity", {}).get(sev, 0)
        total += count
        table.add_row(f"[{sev_colors[sev]}]{sev.upper()}[/]", str(count))
    table.add_row("[bold white]TOTAL[/]", f"[bold]{total}[/]")

    console.print(table)

    risk = stats.get("risk_score", 0)
    risk_color = "green" if risk < 30 else ("yellow" if risk < 60 else "red")
    console.print(f"\n  [bold]Overall Risk Score:[/] [{risk_color}]{risk}/100[/]")

    # Chain Intelligence Summary
    if stats.get("graph_nodes"):
        console.print()
        intel_table = Table(title="🧠  Chain Intelligence Summary", show_lines=True, border_style="cyan")
        intel_table.add_column("Metric", style="bold", min_width=25)
        intel_table.add_column("Value", justify="center", min_width=12)

        intel_table.add_row("Knowledge Graph Nodes", str(stats.get("graph_nodes", 0)))
        intel_table.add_row("Knowledge Graph Edges", str(stats.get("graph_edges", 0)))
        intel_table.add_row("Confirmed Chains", str(stats.get("chains_confirmed", 0)))
        intel_table.add_row("Invalidated Chains", str(stats.get("chains_invalidated", 0)))
        intel_table.add_row("Trust Boundary Crossings", str(stats.get("trust_crossings", 0)))
        intel_table.add_row("Max Privilege Achieved", str(stats.get("max_privilege", "N/A")))
        intel_table.add_row("Attack Hypotheses", str(stats.get("hypotheses_generated", 0)))

        console.print(intel_table)
    console.print()

