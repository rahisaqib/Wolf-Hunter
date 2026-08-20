#!/usr/bin/env python3
"""
Wolf Hunter - Scope Guard & Safety Profiles
Keeps the scanner inside authorized boundaries and enforces a chosen safety
posture. Three responsibilities:

  1. Scope allowlist/denylist  — every target/URL host must be explicitly in
     scope; out-of-scope hosts are refused before any traffic is sent.
  2. Safety profiles           — "safe" / "normal" / "aggressive" presets that
     tune destructive capabilities (brute force, exploitation, OAST) and the
     request rate limit.
  3. Rate limiting + authz gate — a global inter-request throttle and an
     explicit "I am authorized to test this target" gate.

The guard is stored in config["scope_guard"] so the ToolExecutor (and any HTTP
client) can call throttle() before each outbound action.
"""

import time
import threading
from urllib.parse import urlparse

from rich.console import Console
from rich.panel import Panel

console = Console()

# ── Safety profile presets ───────────────────────────────────────
# rate_limit_rps == 0 means "no throttle".
SAFETY_PROFILES = {
    "safe": {
        "force_brute_force": False,     # hard-off, ignores --brute-force
        "force_exploitation": False,    # hard-off, ignores --exploit
        "allow_oast": False,
        "rate_limit_rps": 2.0,
        "require_authorization": True,
        "description": "Non-destructive: brute force & exploitation disabled, 2 req/s, OAST off.",
    },
    "normal": {
        "force_brute_force": None,      # respect user's choice
        "force_exploitation": None,
        "allow_oast": True,
        "rate_limit_rps": 10.0,
        "require_authorization": True,
        "description": "Balanced: honors your flags, 10 req/s, OAST on.",
    },
    "aggressive": {
        "force_brute_force": None,
        "force_exploitation": None,
        "allow_oast": True,
        "rate_limit_rps": 0.0,          # unthrottled
        "require_authorization": True,
        "description": "Fast: honors your flags, no rate limit, OAST on. Use only with clear authorization.",
    },
}

DEFAULT_PROFILE = "normal"


class ScopeGuard:
    """Enforce scope allowlist, safety profile, rate limit, and authorization gate."""

    def __init__(self, config):
        self.config = config
        scope = config.get("scope", {}) or {}
        self.allowlist = [self._norm_host(h) for h in scope.get("allowlist", []) if h]
        self.denylist = [self._norm_host(h) for h in scope.get("denylist", []) if h]
        self.profile_name = config.get("safety_profile", DEFAULT_PROFILE)
        self.profile = SAFETY_PROFILES.get(self.profile_name, SAFETY_PROFILES[DEFAULT_PROFILE])
        self.rate_limit_rps = config.get("rate_limit_rps",
                                         self.profile.get("rate_limit_rps", 0.0))
        self.require_authorization = self.profile.get("require_authorization", True)
        self.authorized = bool(config.get("authorized", False))

        self._lock = threading.Lock()
        self._last_request_ts = 0.0
        self.blocked_count = 0

    # ── host helpers ─────────────────────────────────────────────
    @staticmethod
    def _norm_host(value):
        """Normalize a host/URL/scope entry to a bare lowercase host (no port)."""
        if not value:
            return ""
        v = str(value).strip().lower()
        if "://" in v:
            v = urlparse(v).netloc or v
        # strip credentials + port
        v = v.split("@")[-1].split(":")[0]
        return v.lstrip(".")

    def _host_of(self, target):
        return self._norm_host(target)

    @staticmethod
    def _host_matches(host, pattern):
        """Match host against an allow/deny entry. '*.example.com' matches subdomains."""
        if not host or not pattern:
            return False
        if pattern.startswith("*."):
            base = pattern[2:]
            return host == base or host.endswith("." + base)
        return host == pattern

    # ── scope checks ─────────────────────────────────────────────
    def is_in_scope(self, target):
        """Return (in_scope: bool, reason: str) for a target/URL."""
        host = self._host_of(target)
        if not host:
            return (False, "could not parse a host from the target")
        # Denylist always wins.
        for pat in self.denylist:
            if self._host_matches(host, pat):
                return (False, f"host '{host}' is explicitly denied by scope rule '{pat}'")
        # Empty allowlist == only the primary target is implicitly in scope.
        if not self.allowlist:
            return (True, "no allowlist configured (primary target implicitly in scope)")
        for pat in self.allowlist:
            if self._host_matches(host, pat):
                return (True, f"host '{host}' matches allow rule '{pat}'")
        return (False, f"host '{host}' is not in the scope allowlist")

    def enforce_target(self, target):
        """Hard gate before scanning. Returns True if allowed; prints + returns False otherwise."""
        in_scope, reason = self.is_in_scope(target)
        if not in_scope:
            self.blocked_count += 1
            console.print(Panel(
                f"[bold red]⛔ Target refused by Scope Guard[/]\n{target}\n[dim]{reason}[/]",
                border_style="red"))
            return False
        if self.require_authorization and not self.authorized:
            console.print(Panel(
                "[bold red]⛔ Authorization required[/]\n"
                "The active safety profile requires explicit confirmation that you are "
                "authorized to test this target.\n[dim]Pass --authorized (CLI) or answer the "
                "authorization prompt to proceed.[/]",
                border_style="red"))
            return False
        return True

    # ── rate limiting ────────────────────────────────────────────
    def throttle(self):
        """Block just long enough to honor the configured requests-per-second limit."""
        rps = self.rate_limit_rps or 0.0
        if rps <= 0:
            return
        min_interval = 1.0 / rps
        with self._lock:
            now = time.time()
            wait = self._last_request_ts + min_interval - now
            if wait > 0:
                time.sleep(wait)
                now = time.time()
            self._last_request_ts = now

    # ── profile application ──────────────────────────────────────
    def apply_profile(self):
        """Fold the safety profile into the live config (called once at startup)."""
        fb = self.profile.get("force_brute_force")
        if fb is not None:
            self.config["allow_brute_force"] = fb
        fe = self.profile.get("force_exploitation")
        if fe is not None:
            self.config["allow_exploitation"] = fe
        # OAST default from profile unless the user explicitly disabled it.
        if self.config.get("allow_oast", True):
            self.config["allow_oast"] = self.profile.get("allow_oast", True)
        self.config["rate_limit_rps"] = self.rate_limit_rps
        return self.config

    def summary(self):
        rl = "unthrottled" if self.rate_limit_rps <= 0 else f"{self.rate_limit_rps:g} req/s"
        allow = ", ".join(self.allowlist) if self.allowlist else "(primary target only)"
        deny = ", ".join(self.denylist) if self.denylist else "(none)"
        return {
            "profile": self.profile_name,
            "description": self.profile.get("description", ""),
            "rate_limit": rl,
            "authorized": self.authorized,
            "allowlist": allow,
            "denylist": deny,
            "blocked": self.blocked_count,
        }

    def display(self):
        s = self.summary()
        console.print(Panel(
            f"[bold]Safety profile:[/] {s['profile'].upper()}  [dim]{s['description']}[/]\n"
            f"[bold]Rate limit:[/] {s['rate_limit']}\n"
            f"[bold]Authorized:[/] {'[green]yes[/]' if s['authorized'] else '[red]no[/]'}\n"
            f"[bold]Allowlist:[/] {s['allowlist']}\n"
            f"[bold]Denylist:[/] {s['denylist']}",
            title="[bold cyan]🛡  Scope Guard[/]", border_style="cyan"))
