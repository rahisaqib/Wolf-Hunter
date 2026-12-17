#!/usr/bin/env python3
"""Wolf Hunter platform — task engine.

An event-driven loop per task:
  planner reads the exploration graph and dispatches intents
  workers claim one intent each, call tools, write facts/findings back
  the planner wakes again until the goal is proven or no directions remain

Each task runs as one asyncio task; workers of a round run concurrently.
"""

import asyncio
import json
import traceback
import uuid

from server.auth import TaskAuth
from server.graph import AssetGraph, ExplorationGraph
from server.llm import LLMClient, LLMParseError, parse_json_object
from server.prompts import PLANNER_SYSTEM, WORKER_SYSTEM, tool_result_message
from server.scope import TaskScope
from server.tools import ToolBox


class EngineManager:
    """Owns running engines for every task and exposes operator controls."""

    def __init__(self, store, settings, llm_client=None):
        self.store = store
        self.settings = settings
        self.llm = llm_client or LLMClient(settings, store)
        self._exp = ExplorationGraph(store)
        self._assets = AssetGraph(store)
        self._engines = {}
        self._auth_sessions = {}

    # ── lifecycle controls ──────────────────────────────────────
    def start(self, task_id):
        task = self.store.get_task(task_id)
        if not task:
            raise KeyError(task_id)
        if task["status"] in ("done", "timeout", "failed", "cancelled"):
            return False
        existing = self._engines.get(task_id)
        if existing is not None and not existing.done():
            return True
        self.store.update_task(task_id, status="running")
        self._activity(task_id, "status", "system", "engine started")
        loop = asyncio.get_running_loop()
        self._engines[task_id] = loop.create_task(self._run(task_id))
        return True

    def pause(self, task_id):
        task = self.store.get_task(task_id)
        if not task:
            raise KeyError(task_id)
        if task["status"] == "running":
            self.store.update_task(task_id, status="paused")
            self._activity(task_id, "status", "operator", "paused")
        return self.store.get_task(task_id)

    def resume(self, task_id):
        task = self.store.get_task(task_id)
        if not task:
            raise KeyError(task_id)
        if task["status"] == "paused":
            self.store.update_task(task_id, status="running")
            self._activity(task_id, "status", "operator", "resumed")
            existing = self._engines.get(task_id)
            if existing is None or existing.done():
                loop = asyncio.get_running_loop()
                self._engines[task_id] = loop.create_task(self._run(task_id))
        return self.store.get_task(task_id)

    def cancel(self, task_id):
        task = self.store.get_task(task_id)
        if not task:
            raise KeyError(task_id)
        if task["status"] not in ("done", "timeout", "failed", "cancelled"):
            self.store.update_task(task_id, status="cancelled", note="cancelled by operator")
            self._activity(task_id, "status", "operator", "cancelled")
            engine = self._engines.get(task_id)
            if engine and not engine.done():
                engine.cancel()
        return self.store.get_task(task_id)

    async def shutdown(self):
        running = [t for t in self._engines.values() if not t.done()]
        for t in running:
            t.cancel()
        if running:
            await asyncio.gather(*running, return_exceptions=True)
        self._engines.clear()

    def is_running(self, task_id):
        engine = self._engines.get(task_id)
        return bool(engine and not engine.done())

    # ── small helpers ───────────────────────────────────────────
    def _activity(self, task_id, kind, actor, message, data=None):
        try:
            self.store.add_activity(task_id, kind, actor, message, data or {})
        except Exception:
            pass

    def _budget_exceeded(self, task):
        budget_tokens = int(task.get("budget_tokens") or 0)
        budget_turns = int(task.get("budget_turns") or 0)
        tokens_used = int(task.get("tokens_used") or 0)
        turns_used = int(task.get("turns_used") or 0)
        return ((budget_tokens > 0 and tokens_used >= budget_tokens) or
                (budget_turns > 0 and turns_used >= budget_turns))

    def _finish(self, task_id, status, note=""):
        self.store.update_task(task_id, status=status, note=note or "")
        self._activity(task_id, "status", "engine",
                       f"task {status}" + (f": {note}" if note else "")[:380],
                       {"status": status})

    def _mark_goal(self, goal_id, status):
        try:
            self.store.update_node(goal_id, status=status)
        except Exception:
            pass

    # ── main engine loop ────────────────────────────────────────
    async def _run(self, task_id):
        exp = self._exp
        assets = self._assets
        idle_rounds = 0
        try:
            while True:
                task = self.store.get_task(task_id)
                if not task:
                    return
                status = task["status"]
                if status in ("done", "timeout", "failed", "cancelled"):
                    return
                if status == "paused":
                    await asyncio.sleep(0.3)
                    continue

                if self._budget_exceeded(task):
                    self._finish(task_id, "timeout", "budget exhausted")
                    return

                scope = TaskScope(
                    allowed_hosts=task["allowed_hosts"], denied_hosts=task["denied_hosts"],
                    target=task["target"], authorized=task["authorized"],
                    rate_limit_rps=self.settings.rate_limit_rps,
                )
                auth = self._prepare_auth(task, scope)
                goal = exp.get_goal(task_id) or exp.add_goal(task_id, task["goal"])

                action = await self._planner_step(task, exp, assets, scope, auth)

                if action.get("prove_goal"):
                    # Never prove the goal while dispatched intents are still
                    # waiting to run; finish the pending work first.
                    pending_left = self.store.list_nodes(
                        task_id, kind="intent", status="pending")
                    if pending_left:
                        action = {**action, "prove_goal": False}
                    else:
                        summary = (str(action.get("goal_summary") or "").strip()
                                   or "Goal proven by planner.")
                        self._mark_goal(goal["id"], "proven")
                        self._finish(task_id, "done", summary)
                        return

                # Record dispatched intents (deduplicated by title).
                existing_titles = {n["title"].strip().lower()
                                   for n in self.store.list_nodes(task_id, kind="intent")}
                max_intents = max(1, int(self.settings.max_intents_per_round))
                dispatched = 0
                for spec in (action.get("dispatch") or [])[:max_intents]:
                    if not isinstance(spec, dict):
                        continue
                    title = str(spec.get("title") or "").strip()
                    if not title or title.lower() in existing_titles:
                        continue
                    asset_ids = [a for a in (spec.get("asset_ids") or [])
                                 if self.store.get_asset(a)]
                    exp.add_intent(task_id, title=title,
                                   description=str(spec.get("description") or ""),
                                   asset_ids=asset_ids, goal_id=goal["id"])
                    existing_titles.add(title.lower())
                    dispatched += 1
                    self._activity(task_id, "intent", "planner",
                                   f"dispatched: {title}", {"title": title})

                # Claim up to max_workers pending intents and run them concurrently.
                max_workers = max(1, int(task.get("max_workers") or 1))
                claimed = []
                while len(claimed) < max_workers:
                    intent = exp.claim_intent(task_id)
                    if not intent:
                        break
                    claimed.append(intent)

                if claimed:
                    idle_rounds = 0
                    await asyncio.gather(
                        *[self._worker(task_id, intent, exp, assets, scope)
                          for intent in claimed],
                        return_exceptions=True)
                    await asyncio.sleep(0)
                    continue

                pending = self.store.list_nodes(task_id, kind="intent", status="pending")
                running = self.store.list_nodes(task_id, kind="intent", status="running")
                if dispatched == 0 and not pending and not running:
                    idle_rounds += 1
                    if idle_rounds >= 2:
                        summary = (str(action.get("goal_summary") or "").strip()
                                   or "Planner has no remaining uncovered directions.")
                        self._mark_goal(goal["id"], "timeout")
                        self._finish(task_id, "done", summary)
                        return
                await asyncio.sleep(0.2)
        except asyncio.CancelledError:
            task = self.store.get_task(task_id)
            if task and task["status"] not in ("done", "timeout", "failed", "cancelled"):
                self.store.update_task(task_id, status="cancelled")
            raise
        except Exception as e:
            traceback.print_exc()
            try:
                self.store.update_task(task_id, status="failed", note=f"engine error: {e}")
                self._activity(task_id, "error", "engine", f"engine error: {e}")
            except Exception:
                pass

    # ── grey-box authentication ─────────────────────────────────
    def _prepare_auth(self, task, scope):
        """Create (once per task) and set up the grey-box session."""
        task_id = task["id"]
        existing = self._auth_sessions.get(task_id)
        if existing is not None:
            return existing

        auth = TaskAuth(task, scope, self.settings)
        if not auth.enabled:
            self._auth_sessions[task_id] = auth
            return auth

        try:
            result = auth.setup()
            self._activity(
                task_id, "auth", "system",
                f"grey-box auth ({result.get('type')}) setup: "
                f"ok={result.get('ok')} status={result.get('status', '-')}",
                {"auth": auth.summary()})
            traffic = result.get("traffic")
            if traffic:
                self.store.add_traffic(task_id=task_id, source="auth", **traffic)
        except Exception as e:
            self._activity(task_id, "warning", "system",
                           f"grey-box auth setup failed: {e}"[:300])
        self._auth_sessions[task_id] = auth
        return auth

    # ── planner ─────────────────────────────────────────────────
    async def _planner_step(self, task, exp, assets, scope, auth=None):
        task_id = task["id"]
        if not self.llm.available():
            return self._fallback_plan(task, exp, assets, auth)

        overview = exp.overview(task_id)
        overview["scope"] = scope.summary()
        overview["auth"] = auth.summary() if auth else {"enabled": False}
        overview["max_intents_per_round"] = self.settings.max_intents_per_round
        messages = [{"role": "user", "content": json.dumps(overview, default=str)}]

        res = await asyncio.to_thread(
            self.llm.complete, messages, system=PLANNER_SYSTEM,
            task_id=task_id, role="planner", max_tokens=1500)
        if res.error:
            self._activity(task_id, "warning", "planner",
                           f"planner LLM error: {res.error}"[:300])
            return self._fallback_plan(task, exp, assets, auth)
        try:
            action = parse_json_object(res.text)
        except LLMParseError as e:
            self._activity(task_id, "warning", "planner",
                           f"unparseable planner reply: {e}"[:300])
            return {"prove_goal": False, "dispatch": []}
        return action

    def _fallback_plan(self, task, exp, assets, auth=None):
        """Deterministic plan used when no LLM is configured or available."""
        task_id = task["id"]
        intents = self.store.list_nodes(task_id, kind="intent")
        facts = self.store.list_nodes(task_id, kind="fact")
        findings = self.store.list_nodes(task_id, kind="finding")

        if not intents:
            asset_ids = [a["id"] for a in
                         assets.list_assets(company=task.get("company"), task_id=task_id)]
            target = task["target"].rstrip("/")
            authenticated = bool(auth and auth.enabled and auth.result.get("ok"))
            session_note = (" The task's grey-box session (cookies/bearer) is attached "
                            "automatically to http_fetch.") if authenticated else ""
            if authenticated:
                final_url = auth.result.get("final_url") or ""
                verify_description = (
                    f"Fetch {target} and the post-login page {final_url} with the task's "
                    f"authenticated session; record_fact with the observed page title and "
                    f"navigation, then finish_intent.{session_note}")
            else:
                verify_description = (
                    f"Fetch {target} with http_fetch, record_fact with the observed "
                    f"status, page title and navigation, then finish_intent.")
            dispatch = [
                {"title": "Verify authenticated session" if authenticated
                          else "Fetch target root and record baseline facts",
                 "description": verify_description,
                 "asset_ids": asset_ids},
                {"title": "Probe exposed discovery paths",
                 "description": "Fetch /robots.txt and /sitemap.xml within scope, "
                                "record_fact with what was found, then finish_intent.",
                 "asset_ids": asset_ids},
            ]
            return {"prove_goal": False, "dispatch": dispatch}
        if facts or findings:
            pending = [n for n in intents if n["status"] == "pending"]
            if pending:
                return {"prove_goal": False, "dispatch": []}
            summary = (f"Deterministic fallback completed {len(intents)} intent(s), "
                       f"{len(facts)} fact(s), {len(findings)} finding(s)")
            if auth and auth.enabled:
                summary += f" with grey-box auth ({auth.type}, ok={auth.result.get('ok')})"
            return {"prove_goal": True, "goal_summary": summary + "."}
        return {"prove_goal": False, "dispatch": []}

    # ── workers ─────────────────────────────────────────────────
    def _fallback_worker_script(self, task, intent, auth=None):
        """Deterministic tool script used when no LLM is configured."""
        title = (intent.get("title") or "").lower()
        target = task["target"].rstrip("/")
        authenticated = bool(auth and auth.enabled and auth.result.get("ok"))
        if authenticated and ("verify" in title or "auth" in title):
            final_url = auth.result.get("final_url") or ""
            script = [("http_fetch", {"url": target})]
            if final_url and final_url.rstrip("/") != target:
                script.append(("http_fetch", {"url": final_url}))
            script += [
                ("record_fact", {
                    "title": "Authenticated session verified",
                    "body": (f"Grey-box {auth.type} login succeeded and the authenticated "
                             f"session was reused to fetch the target"
                             + (f" and the post-login page {final_url}" if final_url else "")
                             + ".")}),
                ("finish_intent", {"status": "done",
                                   "summary": "Authenticated pages fetched with the task session."}),
            ]
            return script
        if any(w in title for w in ("probe", "path", "exposed")):
            return [
                ("http_fetch", {"url": target + "/robots.txt"}),
                ("http_fetch", {"url": target + "/sitemap.xml"}),
                ("record_fact", {"title": "Probed common discovery paths",
                                 "body": "Fetched /robots.txt and /sitemap.xml as fallback reconnaissance."}),
                ("finish_intent", {"status": "done", "summary": "Common discovery paths probed."}),
            ]
        if any(w in title for w in ("module", "wolf", "scan")):
            return [
                ("run_wolf_module", {"module": "Reconnaissance"}),
                ("finish_intent", {"status": "done",
                                   "summary": "Wolf-Hunter Reconnaissance module executed."}),
            ]
        return [
            ("http_fetch", {"url": target}),
            ("record_fact", {"title": "Target root fetched",
                             "body": "Fetched the target root URL as deterministic fallback recon."}),
            ("finish_intent", {"status": "done",
                               "summary": "Target root fetched and fact recorded."}),
        ]

    async def _worker(self, task_id, intent, exp, assets, scope):
        try:
            await self._worker_loop(task_id, intent, exp, assets, scope)
        except Exception as e:
            traceback.print_exc()
            try:
                exp.complete_intent(intent["id"], "failed", f"worker error: {e}")
            except Exception:
                pass
            self._activity(task_id, "error", "worker",
                           f"worker crashed on '{intent.get('title', '')}': {e}"[:380])

    async def _worker_loop(self, task_id, intent, exp, assets, scope):
        task = self.store.get_task(task_id)
        if not task:
            return
        auth = self._auth_sessions.get(task_id)
        toolbox = ToolBox(task, intent["id"], self.store, self.settings, scope, exp, assets,
                          auth=auth)
        linked_assets = exp.intent_assets(intent["id"])
        payload = {
            "intent": {"id": intent["id"], "title": intent["title"],
                       "description": (intent.get("data") or {}).get("description", "")},
            "assets": [{"id": a["id"], "kind": a["kind"], "value": a["value"]}
                       for a in linked_assets],
            "target": task["target"],
            "scope": scope.summary(),
            "auth": auth.summary() if auth else {"enabled": False},
            "tools": toolbox.tool_docs(),
        }
        messages = [{"role": "user", "content": json.dumps(payload, default=str)}]

        llm_ok = self.llm.available()
        fallback = None if llm_ok else self._fallback_worker_script(task, intent, auth)
        max_turns = max(1, int(self.settings.max_worker_turns))
        nonce_base = uuid.uuid4().hex[:8]
        finished = False

        for turn in range(max_turns):
            task_row = self.store.get_task(task_id)
            while task_row and task_row["status"] == "paused":
                await asyncio.sleep(0.3)
                task_row = self.store.get_task(task_id)
            if not task_row or task_row["status"] in ("cancelled", "done", "timeout", "failed"):
                break
            if self._budget_exceeded(task_row):
                exp.complete_intent(intent["id"], "failed", "budget exhausted")
                self._activity(task_id, "intent", "worker",
                               f"intent '{intent.get('title', '')}' failed: budget exhausted",
                               {"intent_id": intent["id"], "status": "failed"})
                finished = True
                break

            if llm_ok:
                res = await asyncio.to_thread(
                    self.llm.complete, messages, system=WORKER_SYSTEM,
                    task_id=task_id, role="worker", max_tokens=1200)
                if res.error:
                    # Provider selected but unreachable: degrade to the deterministic
                    # fallback script instead of failing the whole intent.
                    self._activity(task_id, "warning", "worker",
                                   f"worker LLM error, switching to fallback: {res.error}"[:300],
                                   {"intent_id": intent["id"]})
                    llm_ok = False
                    fallback = self._fallback_worker_script(task, intent, auth)
                    continue
                self._activity(task_id, "worker", "worker",
                               f"[{intent.get('title', '')[:60]}] turn {turn + 1}: "
                               f"{res.text.strip()[:240]}",
                               {"intent_id": intent["id"], "turn": turn + 1})
                try:
                    action = parse_json_object(res.text)
                except LLMParseError as e:
                    messages.append({"role": "assistant", "content": str(res.text)[:2000]})
                    messages.append({
                        "role": "user",
                        "content": (f"Your reply was not a valid JSON object ({e}). "
                                    "Reply with ONLY one JSON object: "
                                    "{\"thought\": \"...\", \"tool\": \"<name>\", \"args\": {}}")})
                    continue
                messages.append({"role": "assistant",
                                 "content": json.dumps(action, default=str)[:4000]})
            else:
                if fallback:
                    tool_name, tool_args = fallback.pop(0)
                else:
                    tool_name, tool_args = "finish_intent", {
                        "status": "done", "summary": "Fallback finished."}
                action = {"thought": "deterministic fallback", "tool": tool_name,
                          "args": tool_args}

            tool_name = str(action.get("tool") or "").strip()
            tool_args = action.get("args") if isinstance(action.get("args"), dict) else {}

            if tool_name in ("finish", "finish_intent"):
                status = str(tool_args.get("status") or "done").lower()
                if status not in ("done", "failed", "skipped"):
                    status = "done"
                summary = str(tool_args.get("summary") or "")
                exp.complete_intent(intent["id"], status, summary)
                for ni in (tool_args.get("next_intents") or []):
                    if isinstance(ni, dict) and ni.get("title"):
                        exp.add_hint(task_id, intent["id"], str(ni["title"])[:200],
                                     str(ni.get("description") or ""))
                self._activity(
                    task_id, "intent", "worker",
                    f"intent '{intent.get('title', '')}' {status}"
                    + (f": {summary[:200]}" if summary else ""),
                    {"intent_id": intent["id"], "status": status})
                finished = True
                break

            result = await asyncio.to_thread(toolbox.execute, tool_name, tool_args)
            nonce = f"{nonce_base}-{turn}"
            messages.append({"role": "user",
                             "content": tool_result_message(tool_name, result, nonce)})

        if not finished:
            task_row = self.store.get_task(task_id)
            if task_row and task_row["status"] not in ("cancelled", "done", "timeout", "failed"):
                exp.complete_intent(intent["id"], "failed",
                                    f"worker stopped after {max_turns} turns without finishing")
                self._activity(task_id, "intent", "worker",
                               f"intent '{intent.get('title', '')}' failed: max turns",
                               {"intent_id": intent["id"], "status": "failed"})
