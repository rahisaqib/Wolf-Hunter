#!/usr/bin/env python3
"""
Wolf Hunter - Session Manager (Authenticated & Multi-Role Scanning)

Builds and verifies an authenticated requests.Session for each configured role,
so the rest of the scanner can test the target as unauthenticated, user, admin, etc.
This is what unlocks Broken Access Control / IDOR / privilege-escalation testing.

Auth spec lives in config["auth"] (a dict):

    {
      "type": "form",                     # form | bearer | basic | cookie | none
      "login_url": "http://host/login",
      "username_field": "username",
      "password_field": "password",
      "extra_fields": {},                 # any extra POST fields for the login form
      "logged_in_indicator": "Logout",    # string expected in an authenticated page
      "roles": [
        {"name": "admin", "username": "admin", "password": "admin"},
        {"name": "user",  "username": "bob",   "password": "bob123"}
      ]
    }

  - bearer : each role has "token"      -> Authorization: Bearer <token>
  - basic  : each role has username/password
  - cookie : each role has "cookies": {name: value, ...}

authenticate_all() ALWAYS also creates an "unauthenticated" role (a plain session),
which is essential for the access-control diff.
"""

import requests
from rich.console import Console

console = Console()

_UA = "WolfHunter/1.0"


class SessionManager:
    """Creates and verifies one requests.Session per configured role."""

    def __init__(self, target, config):
        self.target = target
        self.config = config
        self.auth = config.get("auth", {}) or {}
        self.target_info = config.get("target_info", {})
        self.base_url = self.target_info.get("url", target)
        self.sessions = {}   # role_name -> requests.Session

    # ──────────────────────────────────────────────────────────────
    def _new_session(self):
        s = requests.Session()
        s.verify = False
        s.headers.update({"User-Agent": _UA})
        return s

    # ──────────────────────────────────────────────────────────────
    def build_session(self, role):
        """Build a session for a single role dict based on the configured auth type."""
        auth_type = (self.auth.get("type") or "none").lower()
        session = self._new_session()

        try:
            if auth_type == "bearer":
                token = role.get("token", "")
                if token:
                    session.headers.update({"Authorization": f"Bearer {token}"})

            elif auth_type == "basic":
                session.auth = (role.get("username", ""), role.get("password", ""))

            elif auth_type == "cookie":
                for k, v in (role.get("cookies") or {}).items():
                    session.cookies.set(k, v)

            elif auth_type == "form":
                self._form_login(session, role)

        except Exception as e:
            console.print(f"  [yellow]⚠ Error building session for role "
                          f"'{role.get('name', '?')}': {e}[/]")
        return session

    # ──────────────────────────────────────────────────────────────
    def _form_login(self, session, role):
        """Perform a form-based login, auto-carrying hidden/CSRF fields."""
        login_url = self.auth.get("login_url")
        if not login_url:
            console.print("  [yellow]⚠ Form auth configured but no login_url provided.[/]")
            return

        user_field = self.auth.get("username_field", "username")
        pass_field = self.auth.get("password_field", "password")
        data = {}

        # Grab the login page to harvest hidden inputs (CSRF tokens, etc.)
        try:
            r = session.get(login_url, timeout=15)
            hidden = self._extract_hidden_fields(r.text)
            data.update(hidden)
        except Exception as e:
            console.print(f"  [yellow]⚠ Could not fetch login page: {e}[/]")

        data[user_field] = role.get("username", "")
        data[pass_field] = role.get("password", "")
        data.update(self.auth.get("extra_fields", {}) or {})

        try:
            session.post(login_url, data=data, timeout=15, allow_redirects=True)
        except Exception as e:
            console.print(f"  [yellow]⚠ Login POST failed for role "
                          f"'{role.get('name', '?')}': {e}[/]")

    # ──────────────────────────────────────────────────────────────
    def _extract_hidden_fields(self, html):
        """Return a dict of hidden input name->value from an HTML login form."""
        fields = {}
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(html, "html.parser")
            for inp in soup.find_all("input"):
                itype = (inp.get("type") or "").lower()
                name = inp.get("name")
                if not name:
                    continue
                if itype in ("hidden", "") or "csrf" in name.lower() or "token" in name.lower():
                    fields[name] = inp.get("value", "")
        except Exception:
            pass
        return fields

    # ──────────────────────────────────────────────────────────────
    def verify_login(self, session, role):
        """Best-effort check that the session is actually authenticated."""
        indicator = self.auth.get("logged_in_indicator")
        try:
            r = session.get(self.base_url, timeout=15, allow_redirects=True)
        except Exception:
            return False
        if indicator:
            return indicator.lower() in (r.text or "").lower()
        # No indicator configured: accept any non-error response as "session established".
        return r.status_code < 500

    # ──────────────────────────────────────────────────────────────
    def authenticate_all(self):
        """Authenticate every configured role. Always includes 'unauthenticated'."""
        self.sessions = {"unauthenticated": self._new_session()}

        roles = self.auth.get("roles", []) or []
        auth_type = (self.auth.get("type") or "none").lower()

        if auth_type == "none" or not roles:
            console.print("  [dim]No authenticated roles configured — "
                          "running unauthenticated only.[/]")
            self.config["auth_sessions"] = self.sessions
            return self.sessions

        console.print(f"  [cyan]Authenticating {len(roles)} role(s) via '{auth_type}'...[/]")
        for role in roles:
            name = role.get("name", "role")
            try:
                session = self.build_session(role)
                ok = self.verify_login(session, role)
                self.sessions[name] = session
                if ok:
                    console.print(f"  [green]✓ Role '{name}' authenticated[/]")
                else:
                    console.print(f"  [yellow]⚠ Role '{name}' session created but login "
                                  f"could not be confirmed (check credentials/indicator)[/]")
            except Exception as e:
                console.print(f"  [red]✗ Role '{name}' authentication failed: {e}[/]")

        self.config["auth_sessions"] = self.sessions
        return self.sessions

    # ──────────────────────────────────────────────────────────────
    def get_sessions(self):
        return self.sessions

    def get_role_names(self):
        return list(self.sessions.keys())
