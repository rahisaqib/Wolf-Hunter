#!/usr/bin/env python3
"""Wolf Hunter platform — rich terminal rendering helpers."""

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

console = Console()

STATUS_STYLES = {
    "pending": "yellow", "running": "cyan", "paused": "yellow",
    "done": "green", "timeout": "magenta", "failed": "red",
    "cancelled": "dim", "open": "cyan", "proven": "green",
    "active": "cyan", "skipped": "dim",
}
SEVERITY_STYLES = {
    "critical": "bold red", "high": "red", "medium": "yellow",
    "low": "blue", "info": "dim",
}
KIND_STYLES = {
    "goal": "bold cyan", "intent": "cyan", "fact": "green",
    "finding": "red", "hint": "yellow",
}
KIND_TAGS = {
    "goal": "GOAL", "intent": "INTENT", "fact": "FACT",
    "finding": "FINDING", "hint": "HINT",
}


def status_text(status):
    style = STATUS_STYLES.get(str(status), "white")
    return Text(str(status or "-"), style=style)


def print_health(data):
    llm = data.get("llm", {})
    console.print(Panel(
        f"[bold]Server:[/] [green]ok[/]  version {data.get('version', '?')}\n"
        f"[bold]LLM:[/] provider={llm.get('provider', '?')}  "
        f"model={llm.get('model', '?')}  configured={llm.get('configured', False)}",
        title="Wolf Hunter Platform", border_style="cyan"))


def print_tasks(tasks):
    if not tasks:
        console.print("[dim]No tasks yet. Create one with `create --goal ... --target ... --authorized`.[/]")
        return
    table = Table(title="Tasks", border_style="dim", header_style="bold")
    table.add_column("ID", style="dim", no_wrap=True)
    table.add_column("Status")
    table.add_column("Goal", max_width=46)
    table.add_column("Target", style="cyan", max_width=32)
    table.add_column("Findings", justify="right")
    table.add_column("Intents", justify="right")
    for task in tasks:
        table.add_row(
            task["id"], status_text(task["status"]), task["goal"][:80],
            task["target"], str(task.get("findings_count", 0)),
            f"{task.get('intents_done', 0)} / {task.get('intents_total', 0)}",
        )
    console.print(table)


def _print_counts(detail):
    counts = detail.get("counts", {})
    console.print(
        f"[bold]Intents:[/] {counts.get('intents_done', 0)} done, "
        f"{counts.get('intents_pending', 0)} pending, "
        f"{counts.get('intents_running', 0)} running, "
        f"{counts.get('intents_failed', 0)} failed  |  "
        f"[bold]Facts:[/] {counts.get('facts', 0)}  |  "
        f"[bold]Findings:[/] {counts.get('findings', 0)}  |  "
        f"[bold]Assets:[/] {counts.get('assets', 0)}  |  "
        f"[bold]Hints:[/] {counts.get('hints', 0)}")


def print_task_detail(detail):
    task = detail["task"]
    console.print(Panel(
        f"[bold]Goal:[/] {task['goal']}\n"
        f"[bold]Target:[/] {task['target']}   [bold]Company:[/] {task['company']}\n"
        f"[bold]Status:[/] {task['status']}   [bold]Engine:[/] "
        f"{'running' if detail.get('engine_running') else 'idle'}\n"
        f"[bold]Note:[/] {task.get('note') or '-'}\n"
        f"[bold]Tokens:[/] {task.get('tokens_used', 0)}   "
        f"[bold]Turns:[/] {task.get('turns_used', 0)}",
        title=f"Task {task['id']}", border_style="cyan"))
    _print_counts(detail)
    usage = detail.get("usage") or {}
    if usage:
        console.print(
            f"[dim]LLM usage: {usage.get('calls', 0)} calls, "
            f"{usage.get('prompt_tokens', 0)} prompt + "
            f"{usage.get('completion_tokens', 0)} completion tokens[/]")

    intents = detail.get("intents") or []
    if intents:
        table = Table(title="Intents", border_style="dim", header_style="bold")
        table.add_column("Status")
        table.add_column("Title", max_width=44)
        table.add_column("Description", max_width=54)
        table.add_column("Worker result", max_width=54)
        for intent in intents:
            table.add_row(status_text(intent["status"]), intent["title"],
                          intent.get("description", ""),
                          intent.get("summary", ""))
        console.print(table)


def print_findings(findings):
    if not findings:
        console.print("[dim]No findings recorded yet.[/]")
        return
    table = Table(title="Findings", border_style="dim", header_style="bold")
    table.add_column("Severity")
    table.add_column("Title", max_width=44)
    table.add_column("Endpoint", style="cyan", max_width=34)
    table.add_column("Evidence")
    for f in findings:
        evidence = ", ".join(e.get("quote", "")[:40] for e in (f.get("evidence") or [])) or "-"
        style = SEVERITY_STYLES.get(f.get("severity", ""), "white")
        table.add_row(Text(f.get("severity", "-"), style=style), f["title"],
                      f.get("endpoint", "-"), evidence)
    console.print(table)


def print_graph(graph):
    nodes = {n["id"]: n for n in graph.get("nodes", [])}
    edges = graph.get("edges", [])
    anchors_by_node = {}
    for a in graph.get("anchors", []):
        anchors_by_node.setdefault(a["node_id"], 0)
        anchors_by_node[a["node_id"]] += 1

    children = {}
    roots = []
    for edge in edges:
        children.setdefault(edge["src"], []).append((edge["dst"], edge["relation"]))
    for node_id, node in nodes.items():
        if node["kind"] == "goal":
            roots.append(node_id)

    def node_text(node_id):
        node = nodes[node_id]
        style = KIND_STYLES.get(node["kind"], "white")
        tag = KIND_TAGS.get(node["kind"], node["kind"].upper())
        text = Text()
        text.append(f"[{tag}] ", style=style)
        text.append(node["title"] or node["body"][:60], style="bold")
        if node["kind"] == "finding":
            sev = (node.get("data") or {}).get("severity", "")
            text.append(f"  ({sev})", style=SEVERITY_STYLES.get(sev, "white"))
        elif node["kind"] == "intent":
            text.append(f"  [{node['status']}]", style=STATUS_STYLES.get(node["status"], "white"))
            summary = (node.get("data") or {}).get("summary", "")
            if summary:
                text.append(f" -> {summary[:60]}", style="dim")
        if anchors_by_node.get(node_id):
            text.append(f"  anchors={anchors_by_node[node_id]}", style="dim")
        return text

    if not roots:
        console.print("[dim]No goal node yet.[/]")
        return
    for root_id in roots:
        tree = Tree(node_text(root_id))
        seen = set()

        def add(parent_id, branch):
            for child_id, relation in children.get(parent_id, []):
                if child_id not in nodes or child_id in seen:
                    continue
                seen.add(child_id)
                sub = branch.add(Text(f"{relationship_label(relation)} ")
                                 + node_text(child_id))
                add(child_id, sub)

        add(root_id, tree)
        console.print(tree)


def relationship_label(relation):
    return {
        "spawns": "-spawns->",
        "yields": "-yields->",
        "proves": "-proves->",
        "hinted_by": "-hinted_by->",
    }.get(relation, f"-{relation}->")


def print_traffic(traffic):
    if not traffic:
        console.print("[dim]No captured traffic yet.[/]")
        return
    table = Table(title="Traffic", border_style="dim", header_style="bold")
    table.add_column("ID", style="dim", no_wrap=True)
    table.add_column("Method")
    table.add_column("URL", style="cyan", max_width=52)
    table.add_column("Status", justify="right")
    table.add_column("Body", justify="right")
    table.add_column("When", style="dim")
    for t in traffic:
        table.add_row(t["id"], t["method"], t["url"],
                      str(t.get("status") or "-"),
                      f"{len(t.get('resp_body') or '')}B",
                      (t.get("created_at") or "")[:19])
    console.print(table)


def print_traffic_detail(detail):
    traffic = detail["traffic"]
    console.print(Panel(
        f"[bold]{traffic['method']} {traffic['url']}[/]\n"
        f"[bold]Status:[/] {traffic.get('status')}   [bold]ID:[/] {traffic['id']}",
        title="Traffic exchange", border_style="cyan"))
    console.print("[bold]Request headers:[/]", traffic.get("req_headers"))
    if traffic.get("req_body"):
        console.print(Panel(traffic["req_body"][:2000], title="Request body", border_style="dim"))
    console.print("[bold]Response headers:[/]", traffic.get("resp_headers"))
    console.print(Panel((traffic.get("resp_body") or "")[:4000],
                        title="Response body", border_style="dim"))
    evidence = detail.get("evidence") or []
    if evidence:
        console.print("[bold]Evidence:[/]")
        for ev in evidence:
            console.print(f"  {ev['id']}  finding={ev['finding_id']}  quote={ev.get('quote', '')[:120]}")


def print_assets(assets):
    if not assets:
        console.print("[dim]No assets recorded yet.[/]")
        return
    table = Table(title="Assets", border_style="dim", header_style="bold")
    table.add_column("Kind", style="cyan")
    table.add_column("Value", max_width=52)
    table.add_column("Company", style="dim")
    table.add_column("Tested", justify="right")
    table.add_column("Findings", justify="right")
    for a in assets:
        table.add_row(a["kind"], a["value"], a.get("company", "default"),
                      str(a.get("intents_tested", 0)), str(a.get("findings", 0)))
    console.print(table)


def print_usage(data):
    summary = data.get("summary") or {}
    console.print(Panel(
        f"[bold]Calls:[/] {summary.get('calls', 0)}   "
        f"[bold]Prompt tokens:[/] {summary.get('prompt_tokens', 0)}   "
        f"[bold]Completion tokens:[/] {summary.get('completion_tokens', 0)}",
        title="LLM usage", border_style="cyan"))
    records = data.get("records") or []
    if records:
        table = Table(border_style="dim", header_style="bold")
        table.add_column("When", style="dim")
        table.add_column("Role")
        table.add_column("Model")
        table.add_column("Prompt", justify="right")
        table.add_column("Completion", justify="right")
        for r in records[:40]:
            table.add_row((r.get("created_at") or "")[:19], r.get("role", ""),
                          r.get("model", ""), str(r.get("prompt_tokens", 0)),
                          str(r.get("completion_tokens", 0)))
        console.print(table)


def print_activity(activity):
    style = {
        "status": "cyan", "intent": "green", "tool": "dim",
        "planner": "yellow", "warning": "yellow", "error": "red",
        "worker": "white", "llm": "dim", "auth": "magenta",
    }.get(activity.get("kind"), "white")
    ts = (activity.get("created_at") or "")[11:19]
    console.print(
        Text.assemble(
            (f"[{ts}] ", "dim"),
            (f"{activity.get('actor', 'system')}/{activity.get('kind', 'info')}: ", style),
            (activity.get("message", ""), ""),
        ))
