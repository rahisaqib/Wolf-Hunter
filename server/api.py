#!/usr/bin/env python3
"""Wolf Hunter platform — FastAPI REST + SSE API."""

import asyncio
import json
from contextlib import asynccontextmanager
from typing import List, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from server.engine import EngineManager
from server.graph import AssetGraph, ExplorationGraph
from server.scope import normalize_host
from server.settings import Settings
from server.store import Store

TERMINAL_STATUSES = ("done", "timeout", "failed", "cancelled")


class TaskCreate(BaseModel):
    goal: str
    target: str
    company: str = "default"
    allowed_hosts: List[str] = Field(default_factory=list)
    denied_hosts: List[str] = Field(default_factory=list)
    authorized: bool = False
    max_workers: Optional[int] = None
    budget_tokens: Optional[int] = None
    budget_turns: Optional[int] = None
    autostart: bool = True
    auth: Optional[dict] = None


_AUTH_SECRET_FIELDS = ("password", "token", "cookie", "cookies", "secret", "api_key")


def _redact_auth(auth):
    """Never return credentials to clients; keep the shape and health markers."""
    if not isinstance(auth, dict):
        return {}
    redacted = dict(auth)
    for key in _AUTH_SECRET_FIELDS:
        if redacted.get(key):
            redacted[key] = "••••••"
    extra = redacted.get("extra_fields")
    if isinstance(extra, dict):
        redacted["extra_fields"] = {key: "••••••" for key in extra}
    return redacted


def _public_task(task):
    if not task:
        return task
    public = dict(task)
    public["auth"] = _redact_auth(public.get("auth"))
    return public


def _validate_auth(auth):
    if not auth:
        return {}
    if not isinstance(auth, dict):
        raise HTTPException(status_code=400, detail="auth must be an object")
    auth = dict(auth)
    auth_type = str(auth.get("type") or "none").lower()
    if auth_type in ("", "none"):
        return {}
    if auth_type not in ("form", "bearer", "cookie"):
        raise HTTPException(status_code=400,
                            detail="auth.type must be 'form', 'bearer' or 'cookie'")
    auth["type"] = auth_type
    if auth_type == "form":
        if not str(auth.get("login_url") or "").strip():
            raise HTTPException(status_code=400,
                                detail="form auth requires login_url")
        if not str(auth.get("username") or "").strip():
            raise HTTPException(status_code=400,
                                detail="form auth requires username")
    elif auth_type == "bearer" and not str(auth.get("token") or "").strip():
        raise HTTPException(status_code=400, detail="bearer auth requires token")
    elif auth_type == "cookie" and not (auth.get("cookie") or auth.get("cookies")):
        raise HTTPException(status_code=400, detail="cookie auth requires cookie")
    return auth


def _serialize_finding(node, store):
    data = node.get("data") or {}
    return {
        "id": node["id"],
        "task_id": node["task_id"],
        "title": node["title"],
        "severity": data.get("severity", "medium"),
        "description": data.get("description", ""),
        "endpoint": data.get("endpoint", ""),
        "remediation": data.get("remediation", ""),
        "owasp": data.get("owasp", ""),
        "cvss": data.get("cvss"),
        "traffic_id": data.get("traffic_id"),
        "status": node.get("status", "open"),
        "created_at": node.get("created_at"),
        "evidence": store.list_evidence(node["id"]),
    }


def create_app(settings=None):
    settings = settings or Settings()
    store = Store(settings.db_path)
    manager = EngineManager(store, settings)
    exp = ExplorationGraph(store)
    assets = AssetGraph(store)

    @asynccontextmanager
    async def lifespan(app):
        app.state.store = store
        app.state.manager = manager
        yield
        await manager.shutdown()

    app = FastAPI(title="Wolf Hunter Platform", version="0.1.0", lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173",
                       "http://localhost:3000", "http://127.0.0.1:3000"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.state.store = store
    app.state.manager = manager

    def get_task_or_404(task_id):
        task = store.get_task(task_id)
        if not task:
            raise HTTPException(status_code=404, detail="task not found")
        return task

    # ── health / LLM ────────────────────────────────────────────
    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": "0.1.0", "llm": manager.llm.status()}

    @app.get("/api/llm/status")
    def llm_status():
        return {"llm": manager.llm.status(), "usage": store.usage_summary()}

    # ── tasks ───────────────────────────────────────────────────
    @app.post("/api/tasks", status_code=201)
    async def create_task(payload: TaskCreate):
        goal = (payload.goal or "").strip()
        if not goal:
            raise HTTPException(status_code=400, detail="goal is required")
        target = (payload.target or "").strip()
        if not target:
            raise HTTPException(status_code=400, detail="target is required")
        if not target.startswith(("http://", "https://")):
            target = "http://" + target
        if not normalize_host(target):
            raise HTTPException(status_code=400, detail="target has no parsable host")
        if not payload.authorized:
            raise HTTPException(
                status_code=403,
                detail="authorization required: confirm you are authorized to test this target (authorized=true)")

        allowed = [normalize_host(h) for h in payload.allowed_hosts if normalize_host(h)]
        denied = [normalize_host(h) for h in payload.denied_hosts if normalize_host(h)]
        for host in allowed:
            if any(d == host or (d.startswith("*.") and host.endswith(d[1:]))
                   for d in denied):
                raise HTTPException(status_code=400,
                                    detail=f"host '{host}' is both allowed and denied")

        auth = _validate_auth(payload.auth)
        if auth.get("type") == "form":
            login_host = normalize_host(auth.get("login_url"))
            if login_host and login_host not in allowed:
                allowed.append(login_host)

        task = store.create_task(
            goal=goal, target=target, company=payload.company or "default",
            authorized=True, allowed_hosts=allowed, denied_hosts=denied,
            max_workers=payload.max_workers or settings.max_workers_default,
            budget_tokens=(payload.budget_tokens if payload.budget_tokens is not None
                           else settings.budget_tokens_default),
            budget_turns=(payload.budget_turns if payload.budget_turns is not None
                          else settings.budget_turns_default),
            auth=auth,
        )
        target_assets = assets.register_target(target, task["company"])
        goal_node = exp.add_goal(task["id"], goal)
        if target_assets.get("app"):
            store.add_anchor(goal_node["id"], target_assets["app"])
        store.add_activity(task["id"], "status", "operator",
                           f"task created for {target} (company={task['company']})",
                           {"target": target, "goal": goal})

        started = False
        if payload.autostart:
            started = manager.start(task["id"])
        return {
            "task": _public_task(store.get_task(task["id"])),
            "target_assets": {k: v for k, v in target_assets.items() if k != "host"},
            "started": started,
        }

    @app.get("/api/tasks")
    def list_tasks():
        return {"tasks": [_public_task(task) for task in store.list_tasks()]}

    @app.get("/api/tasks/{task_id}")
    def get_task(task_id: str):
        task = _public_task(get_task_or_404(task_id))
        goal = exp.get_goal(task_id)
        nodes = store.list_nodes(task_id)
        intents = [n for n in nodes if n["kind"] == "intent"]
        facts = [n for n in nodes if n["kind"] == "fact"]
        findings = [n for n in nodes if n["kind"] == "finding"]
        hints = [n for n in nodes if n["kind"] == "hint"]
        all_assets = store.list_assets(task_id=task_id)
        return {
            "task": task,
            "goal": goal,
            "engine_running": manager.is_running(task_id),
            "counts": {
                "intents": len(intents),
                "intents_done": sum(1 for n in intents if n["status"] == "done"),
                "intents_pending": sum(1 for n in intents if n["status"] == "pending"),
                "intents_running": sum(1 for n in intents if n["status"] == "running"),
                "intents_failed": sum(1 for n in intents if n["status"] == "failed"),
                "facts": len(facts),
                "findings": len(findings),
                "hints": len(hints),
                "assets": len(all_assets),
            },
            "intents": [
                {"id": n["id"], "title": n["title"], "status": n["status"],
                 "description": (n.get("data") or {}).get("description", ""),
                 "summary": (n.get("data") or {}).get("summary", "")}
                for n in intents
            ],
            "findings": [_serialize_finding(f, store) for f in findings],
            "facts": [
                {"id": n["id"], "title": n["title"], "body": n["body"],
                 "created_at": n["created_at"]}
                for n in facts
            ],
            "hints": [
                {"id": n["id"], "title": n["title"], "body": n["body"],
                 "created_at": n["created_at"]}
                for n in hints
            ],
            "usage": store.usage_summary(task_id),
        }

    @app.post("/api/tasks/{task_id}/start")
    async def start_task(task_id: str):
        task = get_task_or_404(task_id)
        if task["status"] in TERMINAL_STATUSES:
            raise HTTPException(status_code=409, detail=f"task already {task['status']}")
        manager.start(task_id)
        return {"task": _public_task(store.get_task(task_id))}

    @app.post("/api/tasks/{task_id}/pause")
    def pause_task(task_id: str):
        get_task_or_404(task_id)
        return {"task": _public_task(manager.pause(task_id))}

    @app.post("/api/tasks/{task_id}/resume")
    async def resume_task(task_id: str):
        get_task_or_404(task_id)
        return {"task": _public_task(manager.resume(task_id))}

    @app.post("/api/tasks/{task_id}/cancel")
    def cancel_task(task_id: str):
        get_task_or_404(task_id)
        return {"task": _public_task(manager.cancel(task_id))}

    # ── exploration graph / findings ────────────────────────────
    @app.get("/api/tasks/{task_id}/graph")
    def get_graph(task_id: str):
        get_task_or_404(task_id)
        return {
            "nodes": store.list_nodes(task_id),
            "edges": store.list_edges(task_id),
            "anchors": store.list_anchors(task_id),
        }

    @app.get("/api/tasks/{task_id}/findings")
    def get_findings(task_id: str):
        get_task_or_404(task_id)
        return {"findings": [_serialize_finding(n, store)
                             for n in store.list_nodes(task_id, kind="finding")]}

    @app.get("/api/tasks/{task_id}/traffic")
    def get_task_traffic(task_id: str):
        get_task_or_404(task_id)
        return {"traffic": store.list_traffic(task_id)}

    @app.get("/api/tasks/{task_id}/activity")
    def get_activity(task_id: str, after: int = 0, limit: int = 200):
        get_task_or_404(task_id)
        return {
            "activities": store.list_activities(task_id, after_id=after, limit=limit),
            "last_id": store.latest_activity_id(task_id),
        }

    @app.get("/api/tasks/{task_id}/events")
    async def task_events(task_id: str, request: Request, after: int = 0):
        get_task_or_404(task_id)
        last_id = max(0, int(after))

        async def generate():
            nonlocal last_id
            yield ": connected\n\n"
            while True:
                if await request.is_disconnected():
                    break
                rows = store.list_activities(task_id, after_id=last_id, limit=200)
                for row in rows:
                    last_id = row["id"]
                    yield (f"id: {row['id']}\nevent: activity\n"
                           f"data: {json.dumps(row, default=str)}\n\n")
                task = store.get_task(task_id)
                if task and task["status"] in TERMINAL_STATUSES and not rows:
                    yield (f"event: task_status\n"
                           f"data: {json.dumps({'status': task['status']})}\n\n")
                    break
                await asyncio.sleep(0.4)

        return StreamingResponse(generate(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache",
                                          "X-Accel-Buffering": "no"})

    # ── traffic / assets / usage ────────────────────────────────
    @app.get("/api/traffic/{traffic_id}")
    def get_traffic_one(traffic_id: str):
        traffic = store.get_traffic(traffic_id)
        if not traffic:
            raise HTTPException(status_code=404, detail="traffic not found")
        evidence = store._rows(
            "SELECT * FROM evidence WHERE traffic_id=?", (traffic_id,))
        return {"traffic": traffic, "evidence": evidence}

    @app.get("/api/assets")
    def list_assets(company: Optional[str] = None, task_id: Optional[str] = None):
        return {"assets": store.list_assets(company=company, task_id=task_id)}

    @app.get("/api/usage")
    def get_usage(task_id: Optional[str] = None):
        return {"summary": store.usage_summary(task_id),
                "records": store.list_usage(task_id)}

    return app
