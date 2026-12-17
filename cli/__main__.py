#!/usr/bin/env python3
"""Wolf Hunter platform — command-line interface.

Usage:
    python -m cli                                interactive shell
    python -m cli health                         server + LLM status
    python -m cli create --goal G --target T --authorized
    python -m cli tasks                          list tasks
    python -m cli show TASK_ID                   task detail
    python -m cli watch TASK_ID                  live activity stream (SSE)
    python -m cli findings TASK_ID               list findings
    python -m cli graph TASK_ID                  exploration graph as a tree
    python -m cli traffic TASK_ID [--detail ID]  captured traffic
    python -m cli assets [--company NAME]        asset graph with coverage
    python -m cli usage [--task ID]              LLM usage
    python -m cli start|pause|resume|cancel TASK_ID

Global option: --url <server>  (default: WH_SERVER_URL or http://127.0.0.1:8787)
"""

import argparse
import getpass
import json
import shlex
import sys

from cli.client import CliError, WolfHunterClient
from cli import render

REPL_HELP = """Commands:
  health                          server + LLM status
  tasks                           list tasks
  create                          create a task (interactive prompts)
  show <task_id>                  task detail
  watch <task_id> [--replay]      live activity stream (Ctrl+C to stop)
  findings <task_id>              list findings
  graph <task_id>                 exploration graph tree
  traffic <task_id> [--detail <traffic_id>]
  assets [--company NAME]         asset graph + coverage
  usage [--task <task_id>]        LLM usage
  start|pause|resume|cancel <task_id>
  clear                           clear screen
  help                            show this help
  quit | exit                     leave the shell"""


def build_parser():
    parser = argparse.ArgumentParser(
        prog="wolfhunter",
        description="Wolf Hunter platform CLI — control tasks, findings, graphs and traffic.",
        epilog="Run without a command for the interactive shell (wolf>).",
    )
    parser.add_argument("--url", default=None,
                        help="server URL (default: WH_SERVER_URL or http://127.0.0.1:8787)")
    parser.add_argument("--json", action="store_true", help="print raw JSON responses")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("health", help="check server and LLM status")
    sub.add_parser("tasks", help="list tasks")

    create = sub.add_parser("create", help="create and start a task")
    create.add_argument("--goal", required=True)
    create.add_argument("--target", required=True)
    create.add_argument("--company", default="default")
    create.add_argument("--in-scope", action="append", default=[], metavar="HOST")
    create.add_argument("--out-of-scope", action="append", default=[], metavar="HOST")
    create.add_argument("--workers", type=int, default=None)
    create.add_argument("--budget-tokens", type=int, default=None)
    create.add_argument("--budget-turns", type=int, default=None)
    create.add_argument("--authorized", action="store_true",
                        help="confirm you are authorized to test the target")
    create.add_argument("--no-start", action="store_true",
                        help="create the task without starting the engine")
    create.add_argument("--auth-type", choices=["form", "bearer", "cookie"],
                        help="grey-box authentication type")
    create.add_argument("--login-url", help="form login URL (with --auth-type form)")
    create.add_argument("--username", help="form username (with --auth-type form)")
    create.add_argument("--password", help="form password (with --auth-type form)")
    create.add_argument("--token", help="bearer token (with --auth-type bearer)")
    create.add_argument("--cookie", help="Cookie header value (with --auth-type cookie)")
    create.add_argument("--username-field", default=None,
                        help="form username field name (default: username)")
    create.add_argument("--password-field", default=None,
                        help="form password field name (default: password)")

    show = sub.add_parser("show", help="show task detail")
    show.add_argument("task_id")

    watch = sub.add_parser("watch", help="stream live task activity (SSE)")
    watch.add_argument("task_id")
    watch.add_argument("--after", type=int, default=None,
                       help="start after this activity id (default: now)")
    watch.add_argument("--replay", action="store_true",
                       help="replay existing activity before streaming")

    for action in ("start", "pause", "resume", "cancel"):
        cmd = sub.add_parser(action, help=f"{action} a task")
        cmd.add_argument("task_id")

    findings = sub.add_parser("findings", help="list task findings")
    findings.add_argument("task_id")

    graph = sub.add_parser("graph", help="print exploration graph as a tree")
    graph.add_argument("task_id")

    traffic = sub.add_parser("traffic", help="list captured traffic or show one exchange")
    traffic.add_argument("task_id")
    traffic.add_argument("--detail", metavar="TRAFFIC_ID")

    assets = sub.add_parser("assets", help="list asset graph with coverage")
    assets.add_argument("--company")
    assets.add_argument("--task")

    usage = sub.add_parser("usage", help="show LLM usage")
    usage.add_argument("--task")

    sub.add_parser("repl", help="interactive shell")
    return parser


# ── helpers ─────────────────────────────────────────────────────
def _print_json(data):
    print(json.dumps(data, indent=2, default=str))


def _build_auth(args):
    """Build the grey-box auth spec from CLI flags (None when not requested)."""
    auth_type = getattr(args, "auth_type", None)
    if not auth_type:
        return None
    if auth_type == "form":
        if not args.login_url or not args.username:
            raise CliError("form auth requires --login-url and --username")
        return {
            "type": "form",
            "login_url": args.login_url,
            "username": args.username,
            "password": args.password or "",
            "username_field": args.username_field or "username",
            "password_field": args.password_field or "password",
        }
    if auth_type == "bearer":
        if not args.token:
            raise CliError("bearer auth requires --token")
        return {"type": "bearer", "token": args.token}
    if auth_type == "cookie":
        if not args.cookie:
            raise CliError("cookie auth requires --cookie")
        return {"type": "cookie", "cookie": args.cookie}
    raise CliError(f"unsupported auth type '{auth_type}'")


def _show_created(res, json_mode=False):
    if json_mode:
        _print_json(res)
        return
    task = res["task"]
    auth = task.get("auth") or {}
    auth_line = (f"\n[bold]Grey-box:[/] {auth.get('type')} "
                 f"(credentials stored locally, redacted in API output)"
                 if auth.get("type") else "")
    render.console.print(render.Panel(
        f"[bold]Task ID:[/] [cyan]{task['id']}[/]\n"
        f"[bold]Status:[/] {task['status']}   [bold]Started:[/] {res.get('started')}\n"
        f"[bold]Target:[/] {task['target']}\n"
        f"[bold]Goal:[/] {task['goal']}{auth_line}\n"
        f"Watch it: [cyan]python -m cli watch {task['id']}[/]",
        title="Task created", border_style="green"))


# ── command handlers ────────────────────────────────────────────
def run_health(client, json_mode=False):
    data = client.health()
    if json_mode:
        _print_json(data)
    else:
        render.print_health(data)


def run_tasks(client, json_mode=False):
    tasks = client.list_tasks()
    if json_mode:
        _print_json(tasks)
    else:
        render.print_tasks(tasks)


def cmd_create(client, args, json_mode=False):
    if not args.authorized:
        raise CliError("authorization required: pass --authorized to confirm "
                       "you are authorized to test the target")
    res = client.create_task(
        goal=args.goal, target=args.target, company=args.company,
        allowed_hosts=args.in_scope, denied_hosts=args.out_of_scope,
        authorized=True, max_workers=args.workers,
        budget_tokens=args.budget_tokens, budget_turns=args.budget_turns,
        autostart=not args.no_start, auth=_build_auth(args))
    _show_created(res, json_mode)


def _prompt_auth():
    """Interactive grey-box auth prompt; returns an auth dict or None."""
    answer = input("Grey-box auth [none/form/bearer/cookie] (default: none): ").strip().lower()
    if answer in ("", "none"):
        return None
    if answer == "form":
        login_url = input("Login URL: ").strip()
        username = input("Username: ").strip()
        try:
            password = getpass.getpass("Password (hidden): ")
        except (EOFError, KeyboardInterrupt):
            password = ""
        return {"type": "form", "login_url": login_url, "username": username,
                "password": password}
    if answer == "bearer":
        try:
            token = getpass.getpass("Bearer token (hidden): ")
        except (EOFError, KeyboardInterrupt):
            token = ""
        return {"type": "bearer", "token": token}
    if answer == "cookie":
        try:
            cookie = getpass.getpass("Cookie header (hidden): ")
        except (EOFError, KeyboardInterrupt):
            cookie = ""
        return {"type": "cookie", "cookie": cookie}
    render.console.print("[yellow]Unknown auth type; continuing unauthenticated.[/]")
    return None


def cmd_create_interactive(client):
    goal = input("Goal: ").strip()
    if not goal:
        render.console.print("[yellow]Goal is required.[/]")
        return None
    target = input("Target URL or IP: ").strip()
    if not target:
        render.console.print("[yellow]Target is required.[/]")
        return None
    company = input("Company [default]: ").strip() or "default"
    in_scope = [h.strip() for h in
                input("Additional in-scope hosts (comma separated, optional): ").split(",")
                if h.strip()]
    out_scope = [h.strip() for h in
                 input("Out-of-scope hosts (comma separated, optional): ").split(",")
                 if h.strip()]
    auth = _prompt_auth()
    answer = input("Confirm you are authorized to test this target (yes/no): ").strip().lower()
    if answer not in ("yes", "y"):
        render.console.print("[yellow]Aborted: authorization required.[/]")
        return None
    res = client.create_task(goal=goal, target=target, company=company,
                             allowed_hosts=in_scope, denied_hosts=out_scope,
                             authorized=True, auth=auth)
    _show_created(res)
    return res


def run_show(client, task_id, json_mode=False):
    detail = client.get_task(task_id)
    if json_mode:
        _print_json(detail)
    else:
        render.print_task_detail(detail)


def run_action(client, action, task_id, json_mode=False):
    task = client.task_action(task_id, action)
    if json_mode:
        _print_json(task)
    else:
        render.console.print(render.Panel(
            f"[bold]Task:[/] {task['id']}\n[bold]Status:[/] {task['status']}",
            title=f"Task {action}", border_style="cyan"))


def run_findings(client, task_id, json_mode=False):
    findings = client.findings(task_id)
    if json_mode:
        _print_json(findings)
    else:
        render.print_findings(findings)


def run_graph(client, task_id, json_mode=False):
    graph = client.graph(task_id)
    if json_mode:
        _print_json(graph)
    else:
        render.print_graph(graph)


def run_traffic(client, task_id, detail_id=None, json_mode=False):
    if detail_id:
        detail = client.traffic_one(detail_id)
        if json_mode:
            _print_json(detail)
        else:
            render.print_traffic_detail(detail)
        return
    traffic = client.traffic(task_id)
    if json_mode:
        _print_json(traffic)
    else:
        render.print_traffic(traffic)


def run_assets(client, company=None, task_id=None, json_mode=False):
    assets = client.assets(company=company, task_id=task_id)
    if json_mode:
        _print_json(assets)
    else:
        render.print_assets(assets)


def run_usage(client, task_id=None, json_mode=False):
    data = client.usage(task_id)
    if json_mode:
        _print_json(data)
    else:
        render.print_usage(data)


def _watch_event(event, data):
    if event == "activity":
        render.print_activity(data)
    elif event == "task_status":
        status = data.get("status", "?") if isinstance(data, dict) else data
        render.console.print(f"[bold]Task status: {status}[/]")


def cmd_watch(client, task_id, after=None, replay=False, json_mode=False):
    detail = client.get_task(task_id)
    if json_mode:
        _print_json(detail)
    else:
        render.print_task_detail(detail)

    if after is None:
        if replay:
            after = 0
        else:
            after = client.activity(task_id, after=0, limit=1).get("last_id", 0)

    render.console.print("[bold]Watching live activity (Ctrl+C to stop)...[/]")
    try:
        for event, data in client.stream_events(task_id, after=after):
            if json_mode:
                print(json.dumps({"event": event, "data": data}, default=str))
            else:
                _watch_event(event, data)
            if event == "task_status":
                break
    except KeyboardInterrupt:
        if not json_mode:
            render.console.print("\n[dim]Stopped watching.[/]")
        return

    if not json_mode:
        final = client.get_task(task_id)
        task = final["task"]
        render.console.print(render.Panel(
            f"[bold]Status:[/] {task['status']}\n[bold]Note:[/] {task.get('note') or '-'}",
            title=f"Task {task_id}", border_style="green" if task["status"] == "done" else "yellow"))
        render._print_counts(final)


# ── dispatch ────────────────────────────────────────────────────
def dispatch(client, args, json_mode=False):
    command = args.command
    if command in (None, "repl"):
        repl(client, json_mode)
    elif command == "health":
        run_health(client, json_mode)
    elif command == "tasks":
        run_tasks(client, json_mode)
    elif command == "create":
        cmd_create(client, args, json_mode)
    elif command == "show":
        run_show(client, args.task_id, json_mode)
    elif command == "watch":
        cmd_watch(client, args.task_id, after=args.after, replay=args.replay,
                  json_mode=json_mode)
    elif command in ("start", "pause", "resume", "cancel"):
        run_action(client, command, args.task_id, json_mode)
    elif command == "findings":
        run_findings(client, args.task_id, json_mode)
    elif command == "graph":
        run_graph(client, args.task_id, json_mode)
    elif command == "traffic":
        run_traffic(client, args.task_id, detail_id=args.detail, json_mode=json_mode)
    elif command == "assets":
        run_assets(client, company=args.company, task_id=args.task, json_mode=json_mode)
    elif command == "usage":
        run_usage(client, task_id=args.task, json_mode=json_mode)


# ── interactive REPL ────────────────────────────────────────────
def repl(client, json_mode=False):
    render.console.print(render.Panel(
        "Wolf Hunter CLI. Type [bold]help[/] for commands, [bold]quit[/] to exit.\n"
        f"Server: [cyan]{client.base_url}[/]",
        title="wolf hunter", border_style="cyan"))
    parser = build_parser()
    while True:
        try:
            line = input("wolf> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        if line in ("quit", "exit", "q"):
            break
        if line in ("help", "?"):
            print(REPL_HELP)
            continue
        if line == "clear":
            print("\033[2J\033[H", end="")
            continue
        try:
            argv = shlex.split(line)
        except ValueError as e:
            render.console.print(f"[red]Parse error: {e}[/]")
            continue
        if argv[0] == "create":
            try:
                cmd_create_interactive(client)
            except CliError as e:
                render.console.print(f"[red]Error: {e}[/]")
            continue
        try:
            parsed = parser.parse_args(argv)
        except SystemExit:
            continue
        try:
            dispatch(client, parsed, json_mode)
        except CliError as e:
            render.console.print(f"[red]Error: {e}[/]")
        except Exception as e:
            render.console.print(f"[red]{type(e).__name__}: {e}[/]")


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    client = WolfHunterClient(args.url)
    try:
        dispatch(client, args, args.json)
    except CliError as e:
        render.console.print(f"[red]Error: {e}[/]")
        return 1
    except KeyboardInterrupt:
        render.console.print("\n[dim]Interrupted.[/]")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
