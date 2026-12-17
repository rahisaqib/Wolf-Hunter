#!/usr/bin/env python3
"""Wolf Hunter platform — per-task scope guard with allowlist/denylist and rate limiting."""

import threading
import time
from urllib.parse import urlparse


class ScopeError(Exception):
    """Raised when a URL/host is outside the task's authorized scope."""


def normalize_host(value):
    """Turn a URL, host:port, or bare host into a lowercase hostname."""
    if not value:
        return ""
    v = str(value).strip().lower()
    if "://" in v:
        parsed = urlparse(v)
        v = parsed.hostname or parsed.netloc or v
    v = v.split("@")[-1]
    if v.startswith("["):  # IPv6 literal
        v = v.split("]")[0].lstrip("[")
    elif v.count(":") == 1:
        v = v.split(":")[0]
    return v.strip(".")


def host_matches(host, pattern):
    """Match a hostname against a scope entry; '*.example.com' matches subdomains."""
    if not host or not pattern:
        return False
    pattern = normalize_host(pattern)
    if not pattern:
        return False
    if pattern.startswith("*."):
        base = pattern[2:]
        return host == base or host.endswith("." + base)
    return host == pattern


class TaskScope:
    """Enforces allowlist/denylist, authorization flag, and a per-task request throttle."""

    def __init__(self, allowed_hosts=None, denied_hosts=None, target="",
                 authorized=False, rate_limit_rps=5.0):
        self.allowed = [normalize_host(h) for h in (allowed_hosts or []) if h]
        self.denied = [normalize_host(h) for h in (denied_hosts or []) if h]
        target_host = normalize_host(target)
        if target_host and target_host not in self.allowed:
            self.allowed.append(target_host)
        self.authorized = bool(authorized)
        self.rate_limit_rps = float(rate_limit_rps or 0.0)
        self._lock = threading.Lock()
        self._last_request = 0.0
        self.blocked_count = 0

    def is_in_scope(self, url_or_host):
        """Return (allowed: bool, reason: str)."""
        host = normalize_host(url_or_host)
        if not host:
            return False, "could not parse a host from the target"
        for pattern in self.denied:
            if host_matches(host, pattern):
                return False, f"host '{host}' is denied by scope rule '{pattern}'"
        if not self.allowed:
            return False, "no allowlist configured"
        for pattern in self.allowed:
            if host_matches(host, pattern):
                return True, f"host '{host}' matched allow rule '{pattern}'"
        return False, f"host '{host}' is not in the scope allowlist"

    def assure(self, url_or_host):
        """Raise ScopeError unless authorized and in scope."""
        if not self.authorized:
            raise ScopeError("task is not authorized to send traffic to targets")
        allowed, reason = self.is_in_scope(url_or_host)
        if not allowed:
            self.blocked_count += 1
            raise ScopeError(reason)

    def check_url(self, url):
        """Validate a URL for HTTP fetching (scheme + scope)."""
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise ScopeError(f"unsupported URL scheme '{parsed.scheme}'")
        self.assure(url)
        return parsed

    def throttle(self):
        """Sleep just long enough to honor the configured requests-per-second limit."""
        rps = self.rate_limit_rps
        if rps <= 0:
            return
        min_interval = 1.0 / rps
        with self._lock:
            now = time.monotonic()
            wait = self._last_request + min_interval - now
            if wait > 0:
                time.sleep(wait)
                now = time.monotonic()
            self._last_request = now

    def summary(self):
        return {
            "allowlist": list(self.allowed),
            "denylist": list(self.denied),
            "authorized": self.authorized,
            "rate_limit_rps": self.rate_limit_rps,
            "blocked": self.blocked_count,
        }
