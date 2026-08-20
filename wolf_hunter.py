#!/usr/bin/env python3
"""
Wolf Hunter - Full Web Application Security Testing Framework
Main entry point — CLI interface and scan orchestrator.

Usage:
    python3 wolf_hunter.py                          # Interactive mode
    python3 wolf_hunter.py -t http://target.com     # Command-line mode
    python3 wolf_hunter.py --check-deps             # Check tool availability
"""

import sys
import os
import signal
import argparse
import warnings
from datetime import datetime

# Suppress SSL warnings
warnings.filterwarnings("ignore")
os.environ["PYTHONWARNINGS"] = "ignore"

# Ensure project root is in path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rich.console import Console
from rich.panel import Panel

from config import get_config, check_tools
from banner import show_banner, show_disclaimer, show_target_info
from core.tool_executor import ToolExecutor
from core.result_store import ResultStore
from core.target import TargetAnalyzer
from core.orchestrator import ScanOrchestrator

console = Console()


def signal_handler(sig, frame):
    """Handle Ctrl+C gracefully."""
    console.print("\n\n  [bold red]⚠ Scan interrupted by user. Exiting...[/]\n")
    sys.exit(1)


signal.signal(signal.SIGINT, signal_handler)


def parse_args():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Wolf Hunter — Full Web Application Security Testing Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 wolf_hunter.py                                    Interactive mode
  python3 wolf_hunter.py -t http://example.com              Quick scan
  python3 wolf_hunter.py -t http://example.com -m deep      Deep scan
  python3 wolf_hunter.py -t 192.168.1.100 --brute-force     With brute force
  python3 wolf_hunter.py --check-deps                       Check dependencies
        """,
    )
    parser.add_argument("-t", "--target", help="Target URL or IP address")
    parser.add_argument("-m", "--mode", choices=["quick", "standard", "deep"], default=None,
                        help="Scan mode: quick, standard, or deep")
    parser.add_argument("--brute-force", action="store_true", help="Enable brute force testing")
    parser.add_argument("--exploit", action="store_true", help="Enable exploitation testing")
    parser.add_argument("-o", "--output", help="Output directory for reports")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Show every external command live plus step-by-step phase/module trace")
    parser.add_argument("--check-deps", action="store_true", help="Check tool dependencies and exit")
    parser.add_argument("--no-adaptive", action="store_true",
                        help="Disable adaptive planning; run every module regardless of target type")
    parser.add_argument("--html-report", action="store_true",
                        help="Also generate the HTML report file (off by default; terminal report is always shown)")
    # ── Authenticated / multi-role scanning ──
    parser.add_argument("--auth-config", help="Path to a JSON/YAML auth spec for authenticated (multi-role) scanning")
    parser.add_argument("--login-url", help="Login URL (form auth) for a quick single-role authenticated scan")
    parser.add_argument("--username", help="Username for authenticated scan")
    parser.add_argument("--password", help="Password for authenticated scan")
    parser.add_argument("--auth-type", choices=["form", "bearer", "basic", "cookie"], default="form",
                        help="Authentication type (default: form)")
    parser.add_argument("--token", help="Bearer token (when --auth-type bearer)")
    # ── OAST / blind vulnerability testing ──
    parser.add_argument("--oast-host", help="Callback host/IP the target can reach (for blind SSRF/XXE/RCE)")
    parser.add_argument("--oast-port", type=int, default=9999, help="OAST callback server port (default: 9999)")
    parser.add_argument("--no-oast", action="store_true", help="Disable out-of-band (OAST) blind testing")
    # ── Scope guard & safety profiles ──
    parser.add_argument("--safety-profile", choices=["safe", "normal", "aggressive"], default="normal",
                        help="Safety posture: safe (non-destructive), normal (balanced), aggressive (fast). Default: normal")
    parser.add_argument("--in-scope", action="append", default=[], metavar="HOST",
                        help="Host/domain allowed to be tested (repeatable). Supports '*.example.com'. "
                             "The target is always added automatically.")
    parser.add_argument("--out-of-scope", action="append", default=[], metavar="HOST",
                        help="Host/domain that must NEVER be tested (repeatable). Denylist wins over allowlist.")
    parser.add_argument("--rate-limit", type=float, default=None, metavar="RPS",
                        help="Max requests per second (0 = unlimited). Overrides the profile default.")
    parser.add_argument("--authorized", action="store_true",
                        help="Assert you are authorized to test the target (satisfies the authorization gate).")
    # ── Testing methodology: black-box vs grey-box ──
    parser.add_argument("--testing-mode", "--box", dest="testing_mode",
                        choices=["blackbox", "greybox", "auto"], default="auto",
                        help="Testing methodology: 'blackbox' = unauthenticated, full-depth external "
                             "pentest (runs every module, brute force on); 'greybox' = authenticated "
                             "testing using supplied credentials (--login-url/--username/--password or "
                             "--token/--auth-config); 'auto' (default) = grey-box if credentials are "
                             "provided, otherwise black-box.")
    return parser.parse_args()


def load_auth_config(args):
    """Build an auth spec dict from --auth-config file or the quick CLI flags."""
    # 1) Explicit config file (JSON always; YAML if pyyaml available)
    if args.auth_config:
        try:
            with open(args.auth_config, "r") as f:
                raw = f.read()
            if args.auth_config.lower().endswith((".yaml", ".yml")):
                try:
                    import yaml
                    return yaml.safe_load(raw) or {}
                except ImportError:
                    console.print("  [yellow]⚠ PyYAML not installed; cannot read YAML auth config. "
                                  "Convert it to JSON or run: pip3 install pyyaml[/]")
                    return {}
            import json
            return json.loads(raw)
        except Exception as e:
            console.print(f"  [red]✗ Could not read auth config '{args.auth_config}': {e}[/]")
            return {}

    # 2) Quick single-role auth via flags
    if args.auth_type == "bearer" and args.token:
        return {"type": "bearer", "roles": [{"name": "user", "token": args.token}]}
    if args.login_url and args.username:
        return {
            "type": args.auth_type,
            "login_url": args.login_url,
            "username_field": "username",
            "password_field": "password",
            "roles": [{"name": "user", "username": args.username, "password": args.password or ""}],
        }
    if args.auth_type in ("basic",) and args.username:
        return {"type": "basic", "roles": [{"name": "user", "username": args.username,
                                            "password": args.password or ""}]}
    return {}


def apply_testing_mode(config):
    """Resolve black-box vs grey-box testing and tune the scan accordingly.

    - blackbox : unauthenticated, full-depth external pentest. Runs EVERY module
                 (adaptive planning off) and enables brute forcing for thoroughness.
                 (Active exploitation still requires --exploit.)
    - greybox  : authenticated testing using the supplied credentials (config["auth"]).
                 Adaptive planning stays on so tests are tailored to the app.
    - auto     : grey-box when credentials/auth are present, else black-box.

    Returns the resolved mode string.
    """
    mode = (config.get("testing_mode") or "auto").lower()
    auth = config.get("auth") or {}
    has_auth = bool(auth and (auth.get("type") or auth.get("roles") or auth.get("token")))

    if mode == "auto":
        mode = "greybox" if has_auth else "blackbox"

    if mode == "greybox" and not has_auth:
        console.print("  [yellow]⚠ Grey-box testing selected but no credentials were provided. "
                      "Provide --login-url/--username/--password, --token, or --auth-config. "
                      "Falling back to black-box (unauthenticated) testing.[/]")
        mode = "blackbox"

    config["testing_mode"] = mode

    if mode == "blackbox":
        # Full-depth external assessment: don't let the adaptive planner skip
        # modules, and turn brute forcing on so nothing is left untested.
        config["adaptive"] = False
        config["allow_brute_force"] = True
        console.print("  [bold cyan]🕶  Black-box mode:[/] unauthenticated, full-depth pentest "
                      "(all modules, brute force ON).")
    else:
        roles = auth.get("roles") or []
        console.print(f"  [bold cyan]🔑 Grey-box mode:[/] authenticated testing as "
                      f"{len(roles) or 1} role(s) via '{auth.get('type', 'form')}' auth.")
    return mode


def interactive_mode(config):
    """Interactive mode — prompt user for all options."""
    # Target
    target = ""
    while not target:
        target = console.input("\n  [bold cyan]🎯 Enter target (IP or URL):[/] ").strip()
        if not target:
            console.print("  [red]Target cannot be empty.[/]")

    # Testing methodology: black-box vs grey-box
    console.print("\n  [bold]Select testing type:[/]")
    console.print("    [cyan][1][/] Black box — no credentials, full-depth external pentest")
    console.print("    [cyan][2][/] Grey box  — authenticated testing (you provide credentials)")
    tt = console.input("  [bold cyan]Choice [1/2] (default: 1):[/] ").strip()
    if tt == "2":
        config["testing_mode"] = "greybox"
        auth_type = (console.input(
            "  [bold cyan]🔑 Auth type [form/bearer/basic/cookie] (default: form):[/] "
        ).strip().lower() or "form")
        if auth_type == "bearer":
            token = console.input("  [bold cyan]Bearer token:[/] ").strip()
            config["auth"] = {"type": "bearer", "roles": [{"name": "user", "token": token}]}
        else:
            login_url = console.input(
                "  [bold cyan]Login URL (form auth; leave blank for basic/cookie):[/] "
            ).strip()
            username = console.input("  [bold cyan]Username:[/] ").strip()
            password = console.input("  [bold cyan]Password:[/] ").strip()
            config["auth"] = {
                "type": auth_type,
                "login_url": login_url,
                "username_field": "username",
                "password_field": "password",
                "roles": [{"name": "user", "username": username, "password": password}],
            }
    else:
        config["testing_mode"] = "blackbox"

    # Scan mode
    console.print("\n  [bold]Select scan mode:[/]")
    console.print("    [cyan][1][/] Quick   — Top 100 ports, basic tests (~5 min)")
    console.print("    [cyan][2][/] Standard — Top 1000 ports, full tests (~15 min)")
    console.print("    [cyan][3][/] Deep    — All ports, thorough testing (~30+ min)")
    mode_input = console.input("  [bold cyan]Choice [1/2/3] (default: 2):[/] ").strip()
    mode_map = {"1": "quick", "2": "standard", "3": "deep"}
    config["scan_mode"] = mode_map.get(mode_input, "standard")

    # Brute force
    bf = console.input("\n  [bold yellow]🔓 Allow brute force testing? (yes/no, default: no):[/] ").strip().lower()
    config["allow_brute_force"] = bf in ("yes", "y")

    # Exploitation
    exploit = console.input("  [bold red]💀 Allow exploitation attempts? (yes/no, default: no):[/] ").strip().lower()
    config["allow_exploitation"] = exploit in ("yes", "y")

    # Verbosity — show every command live (default: yes)
    vb = console.input("\n  [bold cyan]👁  Show every command live? (yes/no, default: yes):[/] ").strip().lower()
    config["verbose"] = vb not in ("no", "n")

    return target


def main():
    """Main entry point."""
    args = parse_args()

    # ─── Banner ───
    show_banner()

    # ─── Check dependencies only ───
    if args.check_deps:
        config = get_config()
        check_tools(config)
        sys.exit(0)

    # ─── Disclaimer ───
    show_disclaimer()

    # ─── Configuration ───
    config = get_config()

    # ─── Check dependencies ───
    console.print()
    available, missing = check_tools(config)

    # ─── Get target ───
    if args.target:
        target = args.target
        config["scan_mode"] = args.mode or "standard"
        config["allow_brute_force"] = args.brute_force
        config["allow_exploitation"] = args.exploit
        config["verbose"] = args.verbose
        config["auth"] = load_auth_config(args)
        config["allow_oast"] = not args.no_oast
        config["oast_host"] = args.oast_host
        config["oast_port"] = args.oast_port
        config["html_report"] = args.html_report
        config["testing_mode"] = args.testing_mode
    else:
        # interactive_mode() sets config["verbose"] (default True) via its own prompt
        target = interactive_mode(config)

    # ─── Scope guard & safety profile (applies to both modes) ───
    config["safety_profile"] = args.safety_profile
    config["scope"] = {
        "allowlist": list(args.in_scope),
        "denylist": list(args.out_of_scope),
    }
    # The primary target host is always implicitly in scope.
    config["scope"]["allowlist"].append(target)
    if args.rate_limit is not None:
        config["rate_limit_rps"] = args.rate_limit
    config["authorized"] = args.authorized
    config["target"] = target
    # Adaptive planning: tailor which modules run to the detected target type.
    config["adaptive"] = not args.no_adaptive

    # Resolve black-box vs grey-box testing methodology (tunes depth + auth).
    apply_testing_mode(config)

    from core.scope_guard import ScopeGuard
    scope_guard = ScopeGuard(config)
    scope_guard.apply_profile()          # fold profile into brute/exploit/oast/rate-limit
    config["scope_guard"] = scope_guard   # ToolExecutor + HTTP clients throttle through this
    scope_guard.display()

    # Authorization gate: prompt interactively if not already asserted via --authorized.
    if scope_guard.require_authorization and not scope_guard.authorized:
        ans = console.input(
            "\n  [bold red]🛡  Confirm you are AUTHORIZED to test this target (yes/no):[/] "
        ).strip().lower()
        scope_guard.authorized = ans in ("yes", "y")
        config["authorized"] = scope_guard.authorized

    # Hard scope + authorization enforcement before any traffic.
    if not scope_guard.enforce_target(target):
        console.print("\n  [bold red]✗ Aborting: target is out of scope or not authorized.[/]\n")
        sys.exit(1)

    # ─── Output directory ───
    if args.output:
        output_dir = args.output
    else:
        # Create output directory
        safe_target = target.replace("://", "_").replace("/", "_").replace(":", "_")[:50]
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   "wolf_hunter_reports", f"{safe_target}_{timestamp}")
    os.makedirs(output_dir, exist_ok=True)
    config["output_dir"] = output_dir

    # ─── Initialize components ───
    # Ensure verbose is set before ToolExecutor is created (default: visible)
    config.setdefault("verbose", True)
    tool_executor = ToolExecutor(config)
    result_store = ResultStore()

    # ─── Analyze target ───
    console.print()
    console.print(Panel("[bold]Analyzing Target...[/]", border_style="cyan"))
    analyzer = TargetAnalyzer(target, config, tool_executor)
    target_info = analyzer.analyze()

    if not target_info.get("reachable"):
        console.print("\n  [bold red]✗ Target is not reachable. Please check the URL/IP and try again.[/]\n")
        sys.exit(1)

    show_target_info(target_info)

    # Make target info available to all components (auth, modules).
    config["target_info"] = target_info

    # ─── Authenticated / multi-role session setup ───
    if config.get("auth") and (config["auth"].get("type") or "none") != "none":
        console.print()
        console.print(Panel("[bold]Setting up authenticated sessions...[/]", border_style="cyan"))
        try:
            from core.auth.session_manager import SessionManager
            sm = SessionManager(target, config)
            sm.authenticate_all()  # stores sessions into config["auth_sessions"]
            config["auth_manager"] = sm
        except Exception as e:
            console.print(f"  [yellow]⚠ Authentication setup failed ({e}); continuing unauthenticated.[/]")

    # ─── Display scan configuration ───
    console.print(Panel(
        f"  [bold]Target:[/]     {target_info.get('url', target)}\n"
        f"  [bold]Mode:[/]       {config['scan_mode'].upper()}\n"
        f"  [bold]Testing:[/]    {config.get('testing_mode', 'blackbox').upper()}"
        f"{'  (authenticated)' if config.get('testing_mode') == 'greybox' else '  (unauthenticated, full depth)'}\n"
        f"  [bold]Brute Force:[/] {'[green]ENABLED[/]' if config['allow_brute_force'] else '[red]DISABLED[/]'}\n"
        f"  [bold]Exploitation:[/] {'[green]ENABLED[/]' if config['allow_exploitation'] else '[red]DISABLED[/]'}\n"
        f"  [bold]Output:[/]     {output_dir}",
        title="[bold cyan]Scan Configuration[/]",
        border_style="cyan",
    ))

    # ─── Confirmation ───
    confirm = console.input("\n  [bold yellow]Proceed with scan? (yes/no):[/] ").strip().lower()
    if confirm not in ("yes", "y", ""):
        console.print("  [yellow]Scan cancelled.[/]")
        sys.exit(0)

    # ─── Run scan ───
    console.print()
    orchestrator = ScanOrchestrator(target, config, result_store, tool_executor)
    stats = orchestrator.run_full_scan()

    console.print("\n  [bold green]🐺 Wolf Hunter scan complete. Stay safe, hunt smart.[/]\n")


if __name__ == "__main__":
    main()
