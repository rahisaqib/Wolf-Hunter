#!/usr/bin/env python3
"""
Wolf Hunter - OAST Callback Server

A lightweight HTTP "collaborator" that catches out-of-band interactions. When the
scanner injects a unique callback URL into a parameter/header (for blind SSRF, blind
SQLi, XXE, OOB RCE, log4shell, etc.), a vulnerable server will reach back to this
server — proving exploitation even when the response body shows nothing.

Correlation is by a unique token embedded in the callback path:
    http://<host>:<port>/<token>
Any inbound request whose path contains a registered token is recorded against it.

NOTE: The target must be able to reach <host>:<port>. For localhost labs the
auto-detected LAN IP works; for internet targets pass a public --oast-host.
"""

import socket
import threading
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from rich.console import Console

console = Console()

# token -> list of interaction dicts (shared across handler instances)
_INTERACTIONS = {}
_LOCK = threading.Lock()


def _record(token, entry):
    with _LOCK:
        _INTERACTIONS.setdefault(token, []).append(entry)


class _Handler(BaseHTTPRequestHandler):
    server_version = "WolfHunterOAST/1.0"

    def _log_hit(self, method):
        path = self.path or "/"
        entry = {
            "method": method,
            "path": path,
            "client": self.client_address[0] if self.client_address else "",
            "headers": {k: v for k, v in self.headers.items()},
            "timestamp": datetime.now().isoformat(),
        }
        # Correlate against any known token that appears in the path.
        with _LOCK:
            tokens = list(_INTERACTIONS.keys())
        matched = False
        for tok in tokens:
            if tok in path:
                _record(tok, entry)
                matched = True
        if not matched:
            _record("_unmatched", entry)

    def do_GET(self):
        self._log_hit("GET")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length:
                self.rfile.read(length)
        except Exception:
            pass
        self._log_hit("POST")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    # Silence default stderr logging (we do our own).
    def log_message(self, fmt, *args):
        return


class OASTServer:
    """Threaded HTTP callback server for out-of-band interaction detection."""

    def __init__(self, host=None, port=9999):
        self.host = host or self._detect_ip()
        self.port = int(port)
        self._httpd = None
        self._thread = None
        self.running = False

    # ──────────────────────────────────────────────────────────────
    def _detect_ip(self):
        """Best-effort LAN IP detection (works for same-network/localhost labs)."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception:
            return "127.0.0.1"

    # ──────────────────────────────────────────────────────────────
    def start(self):
        try:
            self._httpd = ThreadingHTTPServer(("0.0.0.0", self.port), _Handler)
        except OSError as e:
            console.print(f"  [yellow]⚠ Could not bind OAST server on port {self.port}: {e}[/]")
            return False
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        self.running = True
        console.print(f"  [green]✓ OAST callback server listening at "
                      f"http://{self.host}:{self.port}/[/]")
        return True

    def stop(self):
        if self._httpd:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
        self.running = False

    # ──────────────────────────────────────────────────────────────
    def new_token(self):
        """Register and return a fresh correlation token."""
        token = "wh" + uuid.uuid4().hex[:12]
        with _LOCK:
            _INTERACTIONS.setdefault(token, [])
        return token

    def payload_url(self, token):
        return f"http://{self.host}:{self.port}/{token}"

    def get_interactions(self, token):
        with _LOCK:
            return list(_INTERACTIONS.get(token, []))

    def any_interactions(self, token):
        return len(self.get_interactions(token)) > 0
