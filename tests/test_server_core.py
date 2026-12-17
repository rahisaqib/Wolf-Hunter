#!/usr/bin/env python3
"""Tests for the Wolf Hunter platform server (Phase 1 agent core)."""

import asyncio
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server.api import create_app
from server.auth import TaskAuth
from server.engine import EngineManager
from server.graph import AssetGraph, ExplorationGraph
from server.llm import LLMParseError, LLMResult, parse_json_object
from server.scope import ScopeError, TaskScope
from server.settings import Settings
from server.store import Store


# ── helpers ─────────────────────────────────────────────────────
class FakeLLM:
    """Scripted LLM with the same interface as server.llm.LLMClient."""

    def __init__(self, planner_replies=None, worker_replies=None, available=True, store=None):
        self.planner_replies = list(planner_replies or [])
        self.worker_replies = list(worker_replies or [])
        self._available = available
        self.store = store
        self.calls = []

    def available(self):
        return self._available

    def status(self):
        return {"configured": self._available, "provider": "fake", "model": "fake"}

    def complete(self, messages, system=None, *, task_id=None, role="worker",
                 max_tokens=2048, temperature=0.2):
        self.calls.append({"role": role, "task_id": task_id, "system": system,
                           "messages": list(messages)})
        if role == "planner":
            reply = (self.planner_replies.pop(0) if self.planner_replies
                     else json.dumps({"prove_goal": True, "dispatch": [],
                                      "goal_summary": "done"}))
        else:
            reply = (self.worker_replies.pop(0) if self.worker_replies
                     else json.dumps({"tool": "finish_intent",
                                      "args": {"status": "done", "summary": "finished"}}))
        if self.store and task_id:
            self.store.add_usage(task_id, role, "fake", 10, 5)
        return LLMResult(text=reply, prompt_tokens=10, completion_tokens=5,
                         model="fake", provider="fake")


def make_settings(tmp_path, **overrides):
    base = dict(
        db_path=str(tmp_path / "test.db"),
        llm_provider="none",
        max_workers_default=2,
        rate_limit_rps=0,
    )
    base.update(overrides)
    return Settings(**base)


def new_task(store, tmp_path, **overrides):
    params = dict(goal="Assess the target for web vulnerabilities",
                  target="http://target.test", company="acme", authorized=True,
                  allowed_hosts=["target.test"], denied_hosts=[],
                  max_workers=2, budget_tokens=0, budget_turns=0)
    params.update(overrides)
    task = store.create_task(**params)
    assets = AssetGraph(store)
    exp = ExplorationGraph(store)
    target_assets = assets.register_target(task["target"], task["company"])
    goal = exp.add_goal(task["id"], task["goal"])
    return task, target_assets, goal, exp, assets


# ── scope guard ─────────────────────────────────────────────────
def test_scope_guard_allow_deny_and_scheme():
    scope = TaskScope(allowed_hosts=["example.com", "*.sub.example.com"],
                      denied_hosts=["internal.example.com"],
                      target="https://example.com", authorized=True,
                      rate_limit_rps=0)
    assert scope.is_in_scope("https://example.com/path")[0] is True
    assert scope.is_in_scope("https://api.sub.example.com/x")[0] is True
    assert scope.is_in_scope("https://internal.example.com/")[0] is False
    assert scope.is_in_scope("https://evil.test/")[0] is False
    assert scope.check_url("https://example.com/").hostname == "example.com"
    with pytest.raises(ScopeError):
        scope.check_url("ftp://example.com/file")
    with pytest.raises(ScopeError):
        scope.check_url("https://evil.test/")

    unauth = TaskScope(target="example.com", authorized=False)
    with pytest.raises(ScopeError):
        unauth.assure("example.com")


# ── asset graph ─────────────────────────────────────────────────
def test_asset_graph_deduplicates_and_links_parents(tmp_path):
    store = Store(tmp_path / "assets.db")
    assets = AssetGraph(store)
    first = assets.register_target("https://www.example.com/app", company="acme")
    second = assets.register_target("https://www.example.com/app", company="acme")
    assert first == second  # same ids on repeated registration

    listed = {a["id"]: a for a in assets.list_assets(company="acme")}
    assert listed[first["root"]]["kind"] == "root_domain"
    assert listed[first["service"]]["parent_id"] == first["root"]
    assert listed[first["app"]]["parent_id"] == first["service"]

    endpoint = assets.record_endpoint("acme", "https://www.example.com/login")
    assert endpoint["kind"] == "endpoint"
    assert endpoint["parent_id"] == first["service"]

    # Different companies never collide.
    other = assets.register_target("https://www.example.com/app", company="other")
    assert other["root"] != first["root"]
    store.close()


# ── exploration graph ───────────────────────────────────────────
def test_exploration_graph_edges_and_anchors(tmp_path):
    store = Store(tmp_path / "exp.db")
    task, target_assets, goal, exp, assets = new_task(store, tmp_path)

    intent = exp.add_intent(task["id"], "Recon", "Fetch root",
                            asset_ids=[target_assets["app"]])
    edges = store.list_edges(task["id"])
    assert any(e["src"] == goal["id"] and e["dst"] == intent["id"]
               and e["relation"] == "spawns" for e in edges)
    assert any(a["node_id"] == intent["id"] and a["asset_id"] == target_assets["app"]
               for a in store.list_anchors(task["id"]))

    fact = exp.add_fact(intent["id"], "Server header", "nginx",
                        asset_ids=[target_assets["service"]])
    finding = exp.add_finding(intent["id"], "Missing CSP", severity="medium",
                              description="No CSP header", endpoint="/",
                              evidence_quote="content-security-policy absent")
    relations = {(e["relation"], e["dst"]) for e in store.list_edges(task["id"])}
    assert ("yields", fact["id"]) in relations
    assert ("proves", finding["id"]) in relations
    assert any(a["asset_id"] == target_assets["service"]
               for a in store.list_anchors(task["id"]) if a["node_id"] == fact["id"])

    overview = exp.overview(task["id"])
    assert overview["goal"]["id"] == goal["id"]
    assert any(f["title"] == "Missing CSP" for f in overview["findings"])
    store.close()


# ── grey-box authentication ─────────────────────────────────────
class _LoginHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.startswith("/dashboard"):
            body = b"<html><body>Dashboard <a href='/logout'>Logout</a></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)
            return
        body = (
            "<html><body><form method='post'>"
            "<input type='hidden' name='csrf' value='token123'>"
            "<input name='username'><input type='password' name='password'>"
            "</form></body></html>"
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "sid=preauth; Path=/")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode()
        ok = ("csrf=token123" in body and "username=admin" in body
              and "password=secret" in body)
        if ok:
            self.send_response(302)
            self.send_header("Location", "/dashboard")
            self.send_header("Set-Cookie", "auth=ok; Path=/")
            self.end_headers()
        else:
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b"denied")


def test_task_auth_form_login_with_csrf_and_cookies(tmp_path):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LoginHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    try:
        settings = make_settings(tmp_path)
        task = {"auth": {"type": "form", "login_url": base + "/login",
                         "username": "admin", "password": "secret"}}
        scope = TaskScope(allowed_hosts=["127.0.0.1"], target=base,
                          authorized=True, rate_limit_rps=0)
        auth = TaskAuth(task, scope, settings)
        result = auth.setup()

        assert result["enabled"] is True
        assert result["ok"] is True
        assert result["status"] == 200
        assert "auth" in result["cookies"]
        assert "csrf" in result["hidden_fields"]
        assert result["redirected"] is True

        traffic = result["traffic"]
        assert "username=admin" in traffic["req_body"]
        assert "secret" not in traffic["req_body"]  # password redacted
        assert "password=***" in traffic["req_body"]

        # The session is reused by subsequent requests.
        response = auth.request("GET", base + "/dashboard",
                                timeout=5, verify=False, allow_redirects=True)
        assert response.status_code == 200
        assert "Dashboard" in response.text
    finally:
        server.shutdown()
        server.server_close()


def test_api_auth_validation_and_redaction(tmp_path):
    from fastapi.testclient import TestClient

    app = create_app(make_settings(tmp_path))
    with TestClient(app) as client:
        bad_type = client.post("/api/tasks", json={
            "goal": "grey", "target": "http://target.test", "authorized": True,
            "auth": {"type": "bogus"}})
        assert bad_type.status_code == 400

        missing_login = client.post("/api/tasks", json={
            "goal": "grey", "target": "http://target.test", "authorized": True,
            "auth": {"type": "form", "username": "admin"}})
        assert missing_login.status_code == 400

        created = client.post("/api/tasks", json={
            "goal": "grey-box check", "target": "http://target.test",
            "authorized": True, "autostart": False,
            "auth": {"type": "form", "login_url": "http://target.test/login",
                     "username": "admin", "password": "SuperSecret123"}})
        assert created.status_code == 201
        payload = created.json()
        task_id = payload["task"]["id"]
        assert payload["task"]["auth"]["password"] == "••••••"
        assert payload["task"]["auth"]["username"] == "admin"
        assert "SuperSecret123" not in created.text

        detail = client.get(f"/api/tasks/{task_id}")
        assert "SuperSecret123" not in detail.text
        assert detail.json()["task"]["auth"]["password"] == "••••••"

        listing = client.get("/api/tasks")
        assert "SuperSecret123" not in listing.text
    app.state.store.close()


# ── LLM JSON parsing ────────────────────────────────────────────
def test_parse_json_object_handles_fences_and_prose():
    obj = parse_json_object('```json\n{"prove_goal": true, "dispatch": []}\n```')
    assert obj["prove_goal"] is True
    obj2 = parse_json_object('Here you go: {"tool": "http_fetch", "args": {"url": "http://x"}} thanks')
    assert obj2["tool"] == "http_fetch"
    with pytest.raises(LLMParseError):
        parse_json_object("not json at all")


# ── engine loop with scripted LLM ───────────────────────────────
def test_engine_full_loop_with_fake_llm(tmp_path):
    store = Store(tmp_path / "engine.db")
    settings = make_settings(tmp_path)
    task, target_assets, goal, exp, assets = new_task(store, tmp_path)

    fake = FakeLLM(
        planner_replies=[
            json.dumps({"thought": "start recon", "prove_goal": False, "dispatch": [
                {"title": "Check security headers", "description": "Fetch target and record missing headers",
                 "asset_ids": [target_assets["app"]]}]}),
            json.dumps({"thought": "all covered", "prove_goal": True,
                        "goal_summary": "Header check complete, goal proven.",
                        "dispatch": []}),
        ],
        worker_replies=[
            json.dumps({"thought": "record finding", "tool": "record_finding", "args": {
                "title": "Missing Content-Security-Policy", "severity": "medium",
                "description": "No CSP header on root response", "endpoint": "/",
                "remediation": "Add Content-Security-Policy header"}}),
            json.dumps({"thought": "done", "tool": "finish_intent", "args": {
                "status": "done", "summary": "Header check recorded",
                "next_intents": [{"title": "Deep dive CSP", "description": "Validate CSP policy"}]}}),
        ],
        store=store,
    )
    manager = EngineManager(store, settings, llm_client=fake)

    async def scenario():
        manager.start(task["id"])
        for _ in range(200):
            current = store.get_task(task["id"])
            if current["status"] in ("done", "timeout", "failed", "cancelled"):
                break
            await asyncio.sleep(0.02)
        return store.get_task(task["id"])

    finished = asyncio.run(scenario())

    assert finished["status"] == "done"
    assert "goal proven" in finished["note"].lower()
    assert finished["tokens_used"] == 4 * 15
    assert finished["turns_used"] == 4

    findings = store.list_nodes(task["id"], kind="finding")
    assert len(findings) == 1
    assert findings[0]["title"] == "Missing Content-Security-Policy"
    assert findings[0]["data"]["severity"] == "medium"

    hints = store.list_nodes(task["id"], kind="hint")
    assert any(h["title"] == "Deep dive CSP" for h in hints)

    edges = store.list_edges(task["id"])
    assert any(e["relation"] == "proves" and e["dst"] == findings[0]["id"] for e in edges)
    assert any(e["relation"] == "spawns" for e in edges)

    activities = store.list_activities(task["id"])
    assert any(a["kind"] == "intent" and "dispatched" in a["message"] for a in activities)
    assert any(a["kind"] == "status" and "done" in a["message"] for a in activities)

    usage = store.usage_summary(task["id"])
    assert usage["calls"] == 4
    assert usage["prompt_tokens"] == 40 and usage["completion_tokens"] == 20

    # Main-agent loop: the planner's second call must receive the worker's
    # results (summary + recorded finding) so it can re-plan from them.
    planner_calls = [c for c in fake.calls if c["role"] == "planner"]
    assert len(planner_calls) == 2
    second_situation = json.loads(planner_calls[1]["messages"][0]["content"])
    assert second_situation["worker_results"], "planner must receive worker results"
    result = second_situation["worker_results"][0]
    assert result["status"] == "done"
    assert result["summary"] == "Header check recorded"
    assert result["findings"][0]["title"] == "Missing Content-Security-Policy"
    assert any(i["summary"] == "Header check recorded"
               for i in second_situation["intents"])

    # Worker tool output arrives wrapped in the untrusted-output boundary.
    worker_calls = [c for c in fake.calls if c["role"] == "worker"]
    assert any("<untrusted_tool_output" in m["content"]
               for m in worker_calls[-1]["messages"] if m["role"] == "user")
    store.close()


# ── budgets ─────────────────────────────────────────────────────
def test_engine_stops_when_turn_budget_exhausted(tmp_path):
    store = Store(tmp_path / "budget.db")
    settings = make_settings(tmp_path)
    task, target_assets, goal, exp, assets = new_task(
        store, tmp_path, budget_turns=1, max_workers=1)

    fake = FakeLLM(
        planner_replies=[json.dumps({"prove_goal": False, "dispatch": [
            {"title": "Never finished", "description": "work", "asset_ids": []}]})],
        worker_replies=[json.dumps({"tool": "finish_intent", "args": {"status": "done"}})],
        store=store,
    )
    manager = EngineManager(store, settings, llm_client=fake)

    async def scenario():
        manager.start(task["id"])
        for _ in range(200):
            current = store.get_task(task["id"])
            if current["status"] in ("done", "timeout", "failed", "cancelled"):
                break
            await asyncio.sleep(0.02)
        return store.get_task(task["id"])

    finished = asyncio.run(scenario())
    assert finished["status"] == "timeout"
    assert "budget" in finished["note"].lower()
    assert len(fake.calls) == 1  # planner only; no worker LLM call allowed
    store.close()


def test_engine_finishes_pending_intents_before_proving_goal(tmp_path):
    store = Store(tmp_path / "pending.db")
    settings = make_settings(tmp_path, max_workers_default=1)
    task, target_assets, goal, exp, assets = new_task(
        store, tmp_path, max_workers=1)

    fake = FakeLLM(
        planner_replies=[
            json.dumps({"prove_goal": False, "dispatch": [
                {"title": "First step", "description": "one", "asset_ids": []},
                {"title": "Second step", "description": "two", "asset_ids": []}]}),
            # Planner tries to prove while the second intent is still pending.
            json.dumps({"prove_goal": True, "dispatch": [],
                        "goal_summary": "premature"}),
        ],
        worker_replies=[],  # default finish_intent per worker turn
        store=store,
    )
    manager = EngineManager(store, settings, llm_client=fake)

    async def scenario():
        manager.start(task["id"])
        for _ in range(300):
            current = store.get_task(task["id"])
            if current["status"] in ("done", "timeout", "failed", "cancelled"):
                break
            await asyncio.sleep(0.02)
        return store.get_task(task["id"])

    finished = asyncio.run(scenario())
    assert finished["status"] == "done"
    intents = store.list_nodes(task["id"], kind="intent")
    assert len(intents) == 2
    assert all(n["status"] == "done" for n in intents)
    assert not any(n["status"] == "pending" for n in intents)
    store.close()


# ── deterministic fallback plan (no LLM configured) ────────────
def test_fallback_plan_without_llm(tmp_path):
    store = Store(tmp_path / "fallback.db")
    settings = make_settings(tmp_path)
    task, target_assets, goal, exp, assets = new_task(store, tmp_path)
    manager = EngineManager(store, settings, llm_client=FakeLLM(available=False, store=store))

    plan = manager._fallback_plan(task, exp, assets)
    assert plan["prove_goal"] is False
    assert len(plan["dispatch"]) == 2
    assert all(d["title"] for d in plan["dispatch"])

    for spec in plan["dispatch"]:
        exp.add_intent(task["id"], spec["title"], spec["description"],
                       asset_ids=spec["asset_ids"])
    exp.claim_intent(task["id"])
    intent = store.list_nodes(task["id"], kind="intent")[0]
    script = manager._fallback_worker_script(task, intent)
    assert script[-1][0] == "finish_intent"
    assert any(tool == "http_fetch" for tool, _ in script)

    exp.add_fact(intent["id"], "fact", "body")
    # A pending intent still blocks proving the goal.
    assert manager._fallback_plan(task, exp, assets)["prove_goal"] is False
    exp.complete_intent(intent["id"], "done", "done")
    second = exp.claim_intent(task["id"])
    exp.complete_intent(second["id"], "done", "done")
    assert manager._fallback_plan(task, exp, assets)["prove_goal"] is True
    store.close()


# ── FastAPI surface ─────────────────────────────────────────────
def test_api_task_lifecycle(tmp_path):
    from fastapi.testclient import TestClient

    settings = make_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        # Authorization gate: unconfirmed tasks are refused.
        denied = client.post("/api/tasks", json={
            "goal": "test", "target": "http://target.test", "authorized": False})
        assert denied.status_code == 403

        created = client.post("/api/tasks", json={
            "goal": "Assess target", "target": "target.test", "company": "acme",
            "allowed_hosts": ["target.test"], "authorized": True, "autostart": False})
        assert created.status_code == 201
        data = created.json()
        task_id = data["task"]["id"]
        assert data["task"]["status"] == "pending"
        assert data["started"] is False
        assert "app" in data["target_assets"]

        listing = client.get("/api/tasks").json()["tasks"]
        assert any(t["id"] == task_id for t in listing)
        assert "intents_total" in listing[0] and "intents_done" in listing[0]

        detail = client.get(f"/api/tasks/{task_id}").json()
        assert detail["goal"]["title"] == "Assess target"
        assert detail["counts"]["assets"] >= 1  # goal is anchored to the target app asset
        assert detail["engine_running"] is False
        assert "facts" in detail and "hints" in detail

        activity = client.get(f"/api/tasks/{task_id}/activity").json()
        assert "last_id" in activity and activity["activities"]

        graph = client.get(f"/api/tasks/{task_id}/graph").json()
        assert any(n["kind"] == "goal" for n in graph["nodes"])
        assert any(a["asset_id"] for a in graph["anchors"])

        assets = client.get("/api/assets", params={"company": "acme"}).json()["assets"]
        kinds = {a["kind"] for a in assets}
        assert {"root_domain", "service", "app"} <= kinds

        cancelled = client.post(f"/api/tasks/{task_id}/cancel").json()["task"]
        assert cancelled["status"] == "cancelled"

        events = client.get(f"/api/tasks/{task_id}/events").text
        assert "event: task_status" in events
    app.state.store.close()
