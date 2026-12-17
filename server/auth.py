#!/usr/bin/env python3
"""Wolf Hunter platform — grey-box authentication sessions.

Supports three auth types for authorized authenticated testing:

  form   — GET the login page, collect hidden CSRF-to-cookie fields, POST the
           credentials, keep the resulting cookies in a requests.Session.
  bearer — send `Authorization: Bearer <token>` on every request.
  cookie — send a supplied Cookie header on every request.

The session is created once per task run and reused by the worker `http_fetch`
tool, so every subsequent request carries the authenticated identity.
"""

import re

import requests

SENSITIVE_KEYS = ("password", "pass", "pwd", "token", "secret")


class AuthError(RuntimeError):
    """Raised when a grey-box session cannot be established."""


def _redact_form(data):
    parts = []
    for key, value in data.items():
        if any(s in key.lower() for s in SENSITIVE_KEYS):
            value = "***"
        parts.append(f"{key}={value}")
    return "&".join(parts)


class TaskAuth:
    """Per-task grey-box authentication session."""

    def __init__(self, task, scope, settings):
        self.spec = (task or {}).get("auth") or {}
        self.type = str(self.spec.get("type") or "none").lower()
        self.scope = scope
        self.settings = settings
        self.session = None
        self.result = {"enabled": self.enabled, "type": self.type, "ok": False}

    @property
    def enabled(self):
        return self.type in ("form", "bearer", "cookie") and bool(self.spec)

    def setup(self):
        if not self.enabled:
            return self.result
        if self.type == "form":
            self._form_login()
        elif self.type == "bearer":
            self._bearer()
        elif self.type == "cookie":
            self._cookie()
        return self.result

    def summary(self):
        """Safe planner/UI summary (never includes secrets)."""
        safe = {k: v for k, v in self.result.items() if k != "traffic"}
        return safe

    # ── request plumbing ────────────────────────────────────────
    def request(self, method, url, **kwargs):
        if self.session is not None:
            return self.session.request(method, url, **kwargs)
        return requests.request(method, url, **kwargs)

    def _client(self):
        if self.session is None:
            self.session = requests.Session()
        return self.session

    # ── auth types ──────────────────────────────────────────────
    def _form_login(self):
        login_url = str(self.spec.get("login_url") or "").strip()
        if not login_url:
            raise AuthError("form auth requires a login_url")
        self.scope.check_url(login_url)

        username = str(self.spec.get("username") or "")
        password = str(self.spec.get("password") or "")
        username_field = str(self.spec.get("username_field") or "username")
        password_field = str(self.spec.get("password_field") or "password")
        client = self._client()

        self.scope.throttle()
        try:
            page = client.get(login_url, timeout=self.settings.request_timeout,
                              verify=False, allow_redirects=True)
        except requests.RequestException as e:
            raise AuthError(f"login page request failed: {e}") from e

        hidden = {}
        for tag in re.findall(r"<input\b[^>]*>", page.text or "", flags=re.I):
            if not re.search(r'type\s*=\s*["\']hidden["\']', tag, re.I):
                continue
            name = re.search(r'name\s*=\s*["\']([^"\']+)["\']', tag, re.I)
            value = re.search(r'value\s*=\s*["\']([^"\']*)["\']', tag, re.I)
            if name:
                hidden[name.group(1)] = value.group(1) if value else ""

        data = dict(hidden)
        extra = self.spec.get("extra_fields") or {}
        if isinstance(extra, dict):
            data.update({str(k): str(v) for k, v in extra.items()})
        data[username_field] = username
        data[password_field] = password

        self.scope.throttle()
        try:
            resp = client.post(
                login_url, data=data, timeout=self.settings.request_timeout,
                verify=False, allow_redirects=True,
                headers={"Content-Type": "application/x-www-form-urlencoded"})
        except requests.RequestException as e:
            raise AuthError(f"login request failed: {e}") from e

        cookies = client.cookies.get_dict()
        final_url = str(resp.url)
        login_path = login_url.split("?")[0].rstrip("/")
        left_login = login_path not in final_url
        body = (resp.text or "").lower()
        logout_marker = any(marker in body for marker in ("logout", "sign out", "log out"))
        ok = resp.status_code < 400 and (left_login or logout_marker or bool(cookies))

        self.result = {
            "enabled": True,
            "type": "form",
            "ok": bool(ok),
            "status": resp.status_code,
            "login_url": login_url,
            "final_url": final_url,
            "redirected": left_login,
            "logout_marker": logout_marker,
            "cookies": sorted(cookies.keys()),
            "hidden_fields": sorted(hidden.keys()),
        }
        self.result["traffic"] = {
            "method": "POST",
            "url": login_url,
            "req_headers": {"Content-Type": "application/x-www-form-urlencoded"},
            "req_body": _redact_form(data)[:8000],
            "status": resp.status_code,
            "resp_headers": dict(resp.headers),
            "resp_body": (resp.text or "")[:4000],
            "note": "grey-box form login (credentials redacted)",
        }

    def _bearer(self):
        token = str(self.spec.get("token") or "").strip()
        if not token:
            raise AuthError("bearer auth requires a token")
        self._client().headers.update({"Authorization": f"Bearer {token}"})
        self.result = {"enabled": True, "type": "bearer", "ok": True,
                       "header": "Authorization: Bearer ***"}

    def _cookie(self):
        raw = self.spec.get("cookie") or self.spec.get("cookies")
        cookie_dict = {}
        if isinstance(raw, dict):
            cookie_dict = {str(k): str(v) for k, v in raw.items()}
        elif isinstance(raw, str):
            for pair in raw.split(";"):
                if "=" in pair:
                    key, value = pair.split("=", 1)
                    if key.strip():
                        cookie_dict[key.strip()] = value.strip()
        if not cookie_dict:
            raise AuthError("cookie auth requires a cookie value")
        self._client().cookies.update(cookie_dict)
        self.result = {"enabled": True, "type": "cookie", "ok": bool(cookie_dict),
                       "cookies": sorted(cookie_dict.keys())}
