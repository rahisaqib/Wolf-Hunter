#!/usr/bin/env python3
"""
Wolf Hunter - HTTP Transcript Recorder
A shared, in-memory log of every HTTP request/response pair issued by the
scanner's own Python HTTP clients (chain exploiter, OAST tester, deep crawler,
etc.). Surfaced live in the TUI dashboard and embedded in the final report so an
analyst can review the exact wire traffic behind each finding.

Each entry:
  {seq, timestamp, module, method, url, req_headers, req_body,
   status, resp_headers, resp_body, duration_ms, note}
"""

from datetime import datetime

# Shared ordered list of transcript entries.
HTTP_TRANSCRIPT = []

# Cap the number of stored bodies so a big crawl can't exhaust memory.
_MAX_BODY = 4000
_MAX_ENTRIES = 2000


def get_transcript():
    """Return the shared list of recorded HTTP request/response pairs."""
    return HTTP_TRANSCRIPT


def clear_transcript():
    """Reset the transcript (used between scans / in tests)."""
    HTTP_TRANSCRIPT.clear()


def _truncate(value, limit=_MAX_BODY):
    try:
        s = value if isinstance(value, str) else str(value)
    except Exception:
        return ""
    if len(s) > limit:
        return s[:limit] + f"\n... [truncated {len(s) - limit} bytes]"
    return s


def record_http(module, method, url, status=None, req_headers=None, req_body=None,
                resp_headers=None, resp_body=None, duration_ms=None, note=""):
    """Append one HTTP request/response pair to the shared transcript (never raises)."""
    try:
        if len(HTTP_TRANSCRIPT) >= _MAX_ENTRIES:
            return None
        entry = {
            "seq": len(HTTP_TRANSCRIPT) + 1,
            "timestamp": datetime.now().isoformat(),
            "module": module or "",
            "method": (method or "GET").upper(),
            "url": url or "",
            "req_headers": dict(req_headers or {}),
            "req_body": _truncate(req_body or ""),
            "status": status,
            "resp_headers": dict(resp_headers or {}),
            "resp_body": _truncate(resp_body or ""),
            "duration_ms": round(duration_ms, 1) if duration_ms is not None else None,
            "note": note or "",
        }
        HTTP_TRANSCRIPT.append(entry)
        return entry
    except Exception:
        return None


def record_response(module, response, duration_ms=None, note=""):
    """Convenience: record a `requests` Response object (request + response)."""
    try:
        req = getattr(response, "request", None)
        return record_http(
            module=module,
            method=getattr(req, "method", "GET") if req else "GET",
            url=getattr(response, "url", "") or (getattr(req, "url", "") if req else ""),
            status=getattr(response, "status_code", None),
            req_headers=dict(getattr(req, "headers", {}) or {}) if req else {},
            req_body=getattr(req, "body", "") if req else "",
            resp_headers=dict(getattr(response, "headers", {}) or {}),
            resp_body=getattr(response, "text", "") or "",
            duration_ms=duration_ms,
            note=note,
        )
    except Exception:
        return None
