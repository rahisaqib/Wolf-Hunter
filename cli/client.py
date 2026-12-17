#!/usr/bin/env python3
"""Wolf Hunter platform — HTTP client for the REST + SSE API."""

import json
import os

import requests


class CliError(RuntimeError):
    """User-facing client error (connection, HTTP or protocol)."""


class WolfHunterClient:
    """Thin requests-based client for the Wolf Hunter platform server."""

    def __init__(self, base_url=None, timeout=30):
        self.base_url = (base_url or os.environ.get("WH_SERVER_URL")
                         or "http://127.0.0.1:8787").rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()

    # ── plumbing ────────────────────────────────────────────────
    def _request(self, method, path, json_body=None, params=None,
                 stream=False, timeout=None):
        try:
            return self.session.request(
                method, self.base_url + path, json=json_body, params=params,
                timeout=timeout or self.timeout, stream=stream)
        except requests.RequestException as e:
            raise CliError(f"cannot reach server at {self.base_url}: {e}") from e

    def _json(self, method, path, json_body=None, params=None):
        resp = self._request(method, path, json_body, params)
        if resp.status_code >= 400:
            detail = resp.text[:400]
            try:
                detail = resp.json().get("detail") or detail
            except ValueError:
                pass
            raise CliError(f"server returned {resp.status_code}: {detail}")
        try:
            return resp.json()
        except ValueError as e:
            raise CliError(f"server returned non-JSON response: {resp.text[:200]}") from e

    # ── health / LLM ────────────────────────────────────────────
    def health(self):
        return self._json("GET", "/api/health")

    def llm_status(self):
        return self._json("GET", "/api/llm/status")

    # ── tasks ───────────────────────────────────────────────────
    def create_task(self, goal, target, company="default", allowed_hosts=None,
                    denied_hosts=None, authorized=False, max_workers=None,
                    budget_tokens=None, budget_turns=None, autostart=True, auth=None):
        payload = {
            "goal": goal,
            "target": target,
            "company": company or "default",
            "allowed_hosts": list(allowed_hosts or []),
            "denied_hosts": list(denied_hosts or []),
            "authorized": bool(authorized),
            "autostart": bool(autostart),
        }
        if max_workers is not None:
            payload["max_workers"] = max_workers
        if budget_tokens is not None:
            payload["budget_tokens"] = budget_tokens
        if budget_turns is not None:
            payload["budget_turns"] = budget_turns
        if auth:
            payload["auth"] = auth
        return self._json("POST", "/api/tasks", json_body=payload)

    def list_tasks(self):
        return self._json("GET", "/api/tasks")["tasks"]

    def get_task(self, task_id):
        return self._json("GET", f"/api/tasks/{task_id}")

    def task_action(self, task_id, action):
        return self._json("POST", f"/api/tasks/{task_id}/{action}")["task"]

    def start_task(self, task_id):
        return self.task_action(task_id, "start")

    def pause_task(self, task_id):
        return self.task_action(task_id, "pause")

    def resume_task(self, task_id):
        return self.task_action(task_id, "resume")

    def cancel_task(self, task_id):
        return self.task_action(task_id, "cancel")

    # ── graph / findings / traffic / assets ─────────────────────
    def graph(self, task_id):
        return self._json("GET", f"/api/tasks/{task_id}/graph")

    def findings(self, task_id):
        return self._json("GET", f"/api/tasks/{task_id}/findings")["findings"]

    def traffic(self, task_id):
        return self._json("GET", f"/api/tasks/{task_id}/traffic")["traffic"]

    def traffic_one(self, traffic_id):
        return self._json("GET", f"/api/traffic/{traffic_id}")

    def activity(self, task_id, after=0, limit=200):
        return self._json("GET", f"/api/tasks/{task_id}/activity",
                          params={"after": after, "limit": limit})

    def assets(self, company=None, task_id=None):
        params = {}
        if company:
            params["company"] = company
        if task_id:
            params["task_id"] = task_id
        return self._json("GET", "/api/assets", params=params or None)["assets"]

    def usage(self, task_id=None):
        params = {"task_id": task_id} if task_id else None
        return self._json("GET", "/api/usage", params=params)

    # ── live event stream (Server-Sent Events) ──────────────────
    def stream_events(self, task_id, after=0):
        """Yield (event_name, data) tuples from the task's SSE stream."""
        resp = self._request("GET", f"/api/tasks/{task_id}/events",
                             params={"after": after}, stream=True, timeout=(10, None))
        if resp.status_code >= 400:
            resp.close()
            raise CliError(f"event stream failed with HTTP {resp.status_code}")
        event = None
        data_lines = []
        try:
            for raw in resp.iter_lines(decode_unicode=True):
                if raw is None:
                    continue
                if raw == "":
                    if data_lines:
                        payload = "\n".join(data_lines)
                        try:
                            data = json.loads(payload)
                        except ValueError:
                            data = payload
                        yield (event or "message", data)
                    event = None
                    data_lines = []
                    continue
                if raw.startswith(":"):
                    continue
                if raw.startswith("event:"):
                    event = raw[6:].strip()
                elif raw.startswith("data:"):
                    data_lines.append(raw[5:].strip())
        except requests.RequestException as e:
            raise CliError(f"event stream interrupted: {e}") from e
        finally:
            resp.close()
