#!/usr/bin/env python3
"""Wolf Hunter platform — dual-graph layer.

AssetGraph: shared, company-scoped source of truth for what exists
(root_domain / subdomain / ip / service / app / endpoint).

ExplorationGraph: per-task reasoning graph (goal / intent / fact / finding / hint)
connected by lineage edges (spawns / derived_from / yields / proves / hinted_by)
and linked to assets via anchors.
"""

import socket
from urllib.parse import urlparse


ASSET_KINDS = ("root_domain", "subdomain", "ip", "service", "app", "endpoint")


def _dedup_key(company, kind, value):
    return f"{company or 'default'}|{kind}|{str(value).strip().lower().rstrip('/')}"


def _is_ip(value):
    try:
        socket.inet_aton(value)
        return True
    except OSError:
        return False


def _root_domain(host):
    """Cheap heuristic root-domain extraction (last two labels)."""
    parts = host.split(".")
    if len(parts) >= 2 and not _is_ip(host):
        return ".".join(parts[-2:])
    return host


class AssetGraph:
    """Asset graph operations over the Store."""

    def __init__(self, store):
        self.store = store

    def upsert(self, company, kind, value, parent_id=None, data=None):
        company = company or "default"
        value = str(value).strip()
        if kind not in ASSET_KINDS:
            raise ValueError(f"unknown asset kind '{kind}' (expected one of {ASSET_KINDS})")
        key = _dedup_key(company, kind, value)
        existing = self.store.find_asset(key)
        if existing:
            merged = dict(existing.get("data") or {})
            merged.update(data or {})
            return self.store.update_asset(existing["id"], data=merged,
                                           parent_id=parent_id or existing.get("parent_id"))
        return self.store.insert_asset(company, kind, value, parent_id, key, data)

    def register_target(self, target_url, company="default"):
        """Create/ensure the asset chain for a primary target URL.

        Returns {"root": id, "service": id, "app": id, "host": host}.
        """
        url = target_url
        if "://" not in url:
            url = "http://" + url
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        company = company or "default"

        if _is_ip(host):
            root = self.upsert(company, "ip", host, data={"role": "target"})
        else:
            root_domain = _root_domain(host)
            root = self.upsert(company, "root_domain", root_domain, data={"role": "target"})
            if host != root_domain:
                sub = self.upsert(company, "subdomain", host, parent_id=root["id"])
            else:
                sub = root

        service_value = f"{host}:{port}"
        service = self.upsert(company, "service", service_value, parent_id=root["id"],
                              data={"scheme": parsed.scheme, "host": host, "port": port})
        app = self.upsert(company, "app", f"{parsed.scheme}://{parsed.netloc}",
                          parent_id=service["id"], data={"url": url})
        return {"root": root["id"], "service": service["id"], "app": app["id"], "host": host}

    def ensure_service_asset(self, company, host, port=None, scheme="http"):
        host = (host or "").lower()
        if not host:
            return None
        if _is_ip(host):
            root = self.upsert(company, "ip", host)
            parent = root["id"]
        else:
            root_domain = _root_domain(host)
            root = self.upsert(company, "root_domain", root_domain)
            parent = root["id"]
            if host != root_domain:
                sub = self.upsert(company, "subdomain", host, parent_id=parent)
                parent = sub["id"]
        port = port or (443 if scheme == "https" else 80)
        return self.upsert(company, "service", f"{host}:{port}", parent_id=parent,
                           data={"scheme": scheme, "host": host, "port": port})

    def record_endpoint(self, company, url):
        parsed = urlparse(url if "://" in url else "http://" + url)
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        service = self.ensure_service_asset(company, host, port, parsed.scheme or "http")
        path = parsed.path or "/"
        return self.upsert(company, "endpoint", f"{parsed.scheme or 'http'}://{parsed.netloc}{path}",
                           parent_id=service["id"] if service else None,
                           data={"method_hint": "", "url": url})

    def list_assets(self, company=None, task_id=None):
        return self.store.list_assets(company=company, task_id=task_id)


class ExplorationGraph:
    """Per-task reasoning graph operations over the Store."""

    def __init__(self, store):
        self.store = store

    # ── nodes ───────────────────────────────────────────────────
    def get_goal(self, task_id):
        nodes = self.store.list_nodes(task_id, kind="goal")
        return nodes[0] if nodes else None

    def add_goal(self, task_id, title, body=""):
        existing = self.get_goal(task_id)
        if existing:
            return existing
        return self.store.add_node(task_id, "goal", title=title, body=body,
                                   status="active", data={})

    def add_intent(self, task_id, title, description="", asset_ids=None,
                   goal_id=None, status="pending", data=None):
        """Create an intent node, link it to the goal (spawns) and anchor its assets."""
        data = dict(data or {})
        data["description"] = description
        node = self.store.add_node(task_id, "intent", title=title, body=description,
                                   status=status, data=data)
        goal = self.get_goal(task_id)
        parent_id = goal_id or (goal["id"] if goal else None)
        if parent_id:
            self.store.add_edge(task_id, parent_id, node["id"], "spawns")
        for aid in (asset_ids or []):
            if self.store.get_asset(aid):
                self.store.add_anchor(node["id"], aid)
        return node

    def claim_intent(self, task_id):
        return self.store.claim_pending_intent(task_id)

    def complete_intent(self, intent_id, status="done", summary=""):
        node = self.store.get_node(intent_id)
        if not node:
            return None
        data = dict(node.get("data") or {})
        if summary:
            data["summary"] = summary
        return self.store.update_node(intent_id, status=status, data=data)

    def add_fact(self, intent_id, title, body="", asset_ids=None, derived_intent=True):
        intent = self.store.get_node(intent_id)
        if not intent:
            raise ValueError("intent not found")
        node = self.store.add_node(intent["task_id"], "fact", title=title, body=body,
                                   status="open", data={"intent_id": intent_id})
        self.store.add_edge(intent["task_id"], intent_id, node["id"], "yields")
        for aid in (asset_ids or []):
            if self.store.get_asset(aid):
                self.store.add_anchor(node["id"], aid)
        return node

    def add_hint(self, task_id, intent_id, title, body=""):
        node = self.store.add_node(task_id, "hint", title=title, body=body,
                                   status="open", data={"intent_id": intent_id})
        if intent_id:
            self.store.add_edge(task_id, intent_id, node["id"], "hinted_by")
        return node

    def add_finding(self, intent_id, title, severity="medium", description="",
                    endpoint="", remediation="", owasp="", cvss=None,
                    traffic_id=None, note="", asset_id=None, evidence_quote=""):
        intent = self.store.get_node(intent_id)
        if not intent:
            raise ValueError("intent not found")
        task_id = intent["task_id"]
        data = {
            "severity": (severity or "medium").lower(),
            "description": description or "",
            "endpoint": endpoint or "",
            "remediation": remediation or "",
            "owasp": owasp or "",
            "cvss": cvss,
            "traffic_id": traffic_id,
            "note": note or "",
            "intent_id": intent_id,
            "evidence_state": "SUSPECTED",
        }
        node = self.store.add_node(task_id, "finding", title=title, body=description or "",
                                   status="open", data=data)
        self.store.add_edge(task_id, intent_id, node["id"], "proves")
        if asset_id and self.store.get_asset(asset_id):
            self.store.add_anchor(node["id"], asset_id)
        if endpoint:
            task = self.store.get_task(task_id)
            company = (task or {}).get("company", "default")
            try:
                asset = AssetGraph(self.store).record_endpoint(company, endpoint)
                if asset:
                    self.store.add_anchor(node["id"], asset["id"])
            except Exception:
                pass
        if traffic_id:
            self.store.add_evidence(node["id"], traffic_id=traffic_id,
                                    quote=evidence_quote or "", note=note or "")
        return node

    # ── queries ─────────────────────────────────────────────────
    def intent_assets(self, intent_id):
        return self.store.get_anchored_assets(intent_id)

    def overview(self, task_id):
        """Compact snapshot of the exploration graph for the main (planner) agent.

        Includes `worker_results`: one entry per finished intent holding the
        worker's summary plus the facts/findings/hints that intent produced,
        so the main agent can re-plan from what its workers actually returned.
        """
        task = self.store.get_task(task_id)
        goal = self.get_goal(task_id)
        intents = self.store.list_nodes(task_id, kind="intent")
        facts = self.store.list_nodes(task_id, kind="fact")
        findings = self.store.list_nodes(task_id, kind="finding")
        hints = self.store.list_nodes(task_id, kind="hint")
        edges = self.store.list_edges(task_id)

        fact_by_id = {n["id"]: n for n in facts}
        finding_by_id = {n["id"]: n for n in findings}
        hint_by_id = {n["id"]: n for n in hints}

        # Lineage: what each intent produced (yields -> facts, proves -> findings,
        # hinted_by -> hints).
        produced = {}
        for edge in edges:
            src, dst, relation = edge["src"], edge["dst"], edge["relation"]
            if relation == "yields" and dst in fact_by_id:
                produced.setdefault(src, {"facts": [], "findings": [], "hints": []})[
                    "facts"].append(fact_by_id[dst]["title"])
            elif relation == "proves" and dst in finding_by_id:
                node = finding_by_id[dst]
                data = node.get("data") or {}
                produced.setdefault(src, {"facts": [], "findings": [], "hints": []})[
                    "findings"].append({
                        "title": node["title"],
                        "severity": data.get("severity", ""),
                        "endpoint": data.get("endpoint", ""),
                    })
            elif relation == "hinted_by" and dst in hint_by_id:
                produced.setdefault(src, {"facts": [], "findings": [], "hints": []})[
                    "hints"].append(hint_by_id[dst]["title"])

        intent_rows = []
        worker_results = []
        for node in intents:
            data = node.get("data") or {}
            intent_rows.append({
                "id": node["id"], "title": node["title"], "status": node["status"],
                "description": data.get("description", ""),
                "summary": data.get("summary", ""),
            })
            if node["status"] in ("done", "failed", "skipped"):
                out = produced.get(node["id"], {})
                worker_results.append({
                    "intent": node["title"],
                    "status": node["status"],
                    "summary": data.get("summary", ""),
                    "facts": out.get("facts", [])[:10],
                    "findings": out.get("findings", [])[:10],
                    "hints": out.get("hints", [])[:10],
                })

        return {
            "task": {
                "goal": (task or {}).get("goal", ""),
                "target": (task or {}).get("target", ""),
                "status": (task or {}).get("status", ""),
                "tokens_used": (task or {}).get("tokens_used", 0),
                "turns_used": (task or {}).get("turns_used", 0),
                "budget_tokens": (task or {}).get("budget_tokens", 0),
                "budget_turns": (task or {}).get("budget_turns", 0),
            },
            "goal": {
                "id": (goal or {}).get("id"),
                "title": (goal or {}).get("title", ""),
                "status": (goal or {}).get("status", ""),
            },
            "intents": intent_rows,
            "worker_results": worker_results[-20:],
            "facts": [
                {"id": n["id"], "title": n["title"], "body": (n["body"] or "")[:600]}
                for n in facts[-15:]
            ],
            "findings": [
                {"id": n["id"], "title": n["title"],
                 "severity": (n.get("data") or {}).get("severity", ""),
                 "endpoint": (n.get("data") or {}).get("endpoint", "")}
                for n in findings
            ],
            "hints": [
                {"id": n["id"], "title": n["title"], "body": (n["body"] or "")[:400]}
                for n in hints[-10:]
            ],
        }
