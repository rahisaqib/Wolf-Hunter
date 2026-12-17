#!/usr/bin/env python3
"""Wolf Hunter platform — SQLite persistence layer.

Stores tasks, the exploration graph (nodes/edges/anchors), the shared asset graph,
captured HTTP traffic, evidence, LLM usage records and per-task activity.
"""

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    goal TEXT NOT NULL,
    target TEXT NOT NULL,
    company TEXT NOT NULL DEFAULT 'default',
    status TEXT NOT NULL DEFAULT 'pending',
    mode TEXT NOT NULL DEFAULT 'agent',
    auth TEXT NOT NULL DEFAULT '{}',
    authorized INTEGER NOT NULL DEFAULT 0,
    allowed_hosts TEXT NOT NULL DEFAULT '[]',
    denied_hosts TEXT NOT NULL DEFAULT '[]',
    max_workers INTEGER NOT NULL DEFAULT 2,
    budget_tokens INTEGER NOT NULL DEFAULT 0,
    budget_turns INTEGER NOT NULL DEFAULT 0,
    tokens_used INTEGER NOT NULL DEFAULT 0,
    turns_used INTEGER NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exp_nodes (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    data TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nodes_task_kind ON exp_nodes(task_id, kind, status);

CREATE TABLE IF NOT EXISTS exp_edges (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    src TEXT NOT NULL,
    dst TEXT NOT NULL,
    relation TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_edges_task ON exp_edges(task_id);

CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    company TEXT NOT NULL DEFAULT 'default',
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    parent_id TEXT,
    dedup_key TEXT NOT NULL UNIQUE,
    data TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS anchors (
    node_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (node_id, asset_id)
);

CREATE TABLE IF NOT EXISTS traffic (
    id TEXT PRIMARY KEY,
    task_id TEXT,
    source TEXT NOT NULL DEFAULT 'http_fetch',
    method TEXT NOT NULL DEFAULT 'GET',
    url TEXT NOT NULL,
    req_headers TEXT NOT NULL DEFAULT '{}',
    req_body TEXT NOT NULL DEFAULT '',
    status INTEGER,
    resp_headers TEXT NOT NULL DEFAULT '{}',
    resp_body TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_traffic_task ON traffic(task_id, created_at);

CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    traffic_id TEXT,
    quote TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS llm_usage (
    id TEXT PRIMARY KEY,
    task_id TEXT,
    role TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS activities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT,
    kind TEXT NOT NULL DEFAULT 'info',
    actor TEXT NOT NULL DEFAULT 'system',
    message TEXT NOT NULL,
    data TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_activities_task ON activities(task_id, id);
"""


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id(prefix):
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def _dumps(value):
    return json.dumps(value if value is not None else {}, default=str)


def _loads(value, default):
    if value in (None, ""):
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


class Store:
    """Thread-safe SQLite store used by the server and the task engine."""

    def __init__(self, db_path):
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(SCHEMA)
            self._migrate()
            self._conn.commit()

    def _migrate(self):
        """Add columns introduced after the first schema to existing databases."""
        columns = {row["name"] for row in
                   self._conn.execute("PRAGMA table_info(tasks)").fetchall()}
        if "auth" not in columns:
            self._conn.execute(
                "ALTER TABLE tasks ADD COLUMN auth TEXT NOT NULL DEFAULT '{}'")

    # ── low-level helpers ───────────────────────────────────────
    def _exec(self, sql, params=()):
        with self._lock:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return cur

    def _rows(self, sql, params=()):
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, params).fetchall()]

    def _row(self, sql, params=()):
        rows = self._rows(sql, params)
        return rows[0] if rows else None

    def close(self):
        with self._lock:
            self._conn.close()

    # ── tasks ───────────────────────────────────────────────────
    def _task(self, row):
        if not row:
            return None
        row["authorized"] = bool(row["authorized"])
        row["allowed_hosts"] = _loads(row["allowed_hosts"], [])
        row["denied_hosts"] = _loads(row["denied_hosts"], [])
        row["auth"] = _loads(row.get("auth"), {})
        return row

    def create_task(self, goal, target, company="default", authorized=False,
                    allowed_hosts=None, denied_hosts=None, max_workers=2,
                    budget_tokens=0, budget_turns=0, mode="agent", auth=None):
        task_id = new_id("task")
        ts = now_iso()
        self._exec(
            """INSERT INTO tasks (id, goal, target, company, status, mode, auth,
               authorized, allowed_hosts, denied_hosts, max_workers, budget_tokens,
               budget_turns, tokens_used, turns_used, note, created_at, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,0,0,'',?,?)""",
            (task_id, goal, target, company or "default", "pending", mode,
             _dumps(auth or {}), 1 if authorized else 0,
             _dumps(list(allowed_hosts or [])), _dumps(list(denied_hosts or [])),
             int(max_workers or 2), int(budget_tokens or 0),
             int(budget_turns or 0), ts, ts))
        return self.get_task(task_id)

    def get_task(self, task_id):
        return self._task(self._row("SELECT * FROM tasks WHERE id=?", (task_id,)))

    def list_tasks(self):
        tasks = [self._task(r) for r in self._rows(
            "SELECT * FROM tasks ORDER BY created_at DESC")]
        for t in tasks:
            stats = self._row(
                """SELECT
                     SUM(CASE WHEN kind='finding' THEN 1 ELSE 0 END) AS findings,
                     SUM(CASE WHEN kind='intent' THEN 1 ELSE 0 END) AS intents_total,
                     SUM(CASE WHEN kind='intent' AND status IN ('done','failed','skipped')
                         THEN 1 ELSE 0 END) AS intents_done,
                     SUM(CASE WHEN kind='intent' AND status='pending' THEN 1 ELSE 0 END) AS pending_intents,
                     SUM(CASE WHEN kind='intent' AND status='running' THEN 1 ELSE 0 END) AS running_intents
                   FROM exp_nodes WHERE task_id=?""", (t["id"],))
            t["findings_count"] = int(stats["findings"] or 0)
            t["intents_total"] = int(stats["intents_total"] or 0)
            t["intents_done"] = int(stats["intents_done"] or 0)
            t["pending_intents"] = int(stats["pending_intents"] or 0)
            t["running_intents"] = int(stats["running_intents"] or 0)
        return tasks

    def update_task(self, task_id, **fields):
        if not fields:
            return self.get_task(task_id)
        fields["updated_at"] = now_iso()
        cols = ", ".join(f"{k}=?" for k in fields)
        self._exec(f"UPDATE tasks SET {cols} WHERE id=?",
                   (*fields.values(), task_id))
        return self.get_task(task_id)

    def add_usage(self, task_id, role, model, prompt_tokens=0, completion_tokens=0):
        ts = now_iso()
        usage_id = new_id("llm")
        prompt_tokens = int(prompt_tokens or 0)
        completion_tokens = int(completion_tokens or 0)
        with self._lock:
            self._conn.execute(
                """INSERT INTO llm_usage (id, task_id, role, model, prompt_tokens,
                   completion_tokens, created_at) VALUES (?,?,?,?,?,?,?)""",
                (usage_id, task_id, role, model, prompt_tokens, completion_tokens, ts))
            self._conn.execute(
                """UPDATE tasks SET tokens_used = tokens_used + ?,
                   turns_used = turns_used + 1, updated_at=? WHERE id=?""",
                (prompt_tokens + completion_tokens, ts, task_id))
            self._conn.commit()
        return usage_id

    def list_usage(self, task_id=None):
        if task_id:
            return self._rows(
                "SELECT * FROM llm_usage WHERE task_id=? ORDER BY created_at DESC",
                (task_id,))
        return self._rows("SELECT * FROM llm_usage ORDER BY created_at DESC LIMIT 500")

    def usage_summary(self, task_id=None):
        sql = ("SELECT COUNT(*) AS calls, COALESCE(SUM(prompt_tokens),0) AS prompt_tokens, "
               "COALESCE(SUM(completion_tokens),0) AS completion_tokens FROM llm_usage")
        params = ()
        if task_id:
            sql += " WHERE task_id=?"
            params = (task_id,)
        return self._row(sql, params)

    # ── exploration graph ───────────────────────────────────────
    def _node(self, row):
        if not row:
            return None
        row["data"] = _loads(row["data"], {})
        return row

    def add_node(self, task_id, kind, title="", body="", status="open", data=None):
        node_id = new_id("n")
        ts = now_iso()
        self._exec(
            """INSERT INTO exp_nodes (id, task_id, kind, title, body, status, data,
               created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)""",
            (node_id, task_id, kind, title or "", body or "", status or "open",
             _dumps(data or {}), ts, ts))
        return self.get_node(node_id)

    def get_node(self, node_id):
        return self._node(self._row("SELECT * FROM exp_nodes WHERE id=?", (node_id,)))

    def update_node(self, node_id, **fields):
        if not fields:
            return self.get_node(node_id)
        if "data" in fields:
            fields["data"] = _dumps(fields["data"])
        fields["updated_at"] = now_iso()
        cols = ", ".join(f"{k}=?" for k in fields)
        self._exec(f"UPDATE exp_nodes SET {cols} WHERE id=?",
                   (*fields.values(), node_id))
        return self.get_node(node_id)

    def list_nodes(self, task_id, kind=None, status=None):
        sql = "SELECT * FROM exp_nodes WHERE task_id=?"
        params = [task_id]
        if kind:
            sql += " AND kind=?"
            params.append(kind)
        if status:
            sql += " AND status=?"
            params.append(status)
        sql += " ORDER BY created_at ASC, id ASC"
        return [self._node(r) for r in self._rows(sql, params)]

    def add_edge(self, task_id, src, dst, relation):
        edge_id = new_id("e")
        self._exec(
            """INSERT INTO exp_edges (id, task_id, src, dst, relation, created_at)
               VALUES (?,?,?,?,?,?)""",
            (edge_id, task_id, src, dst, relation, now_iso()))
        return edge_id

    def list_edges(self, task_id):
        return self._rows(
            "SELECT * FROM exp_edges WHERE task_id=? ORDER BY created_at ASC", (task_id,))

    def add_anchor(self, node_id, asset_id):
        try:
            self._exec(
                "INSERT OR IGNORE INTO anchors (node_id, asset_id, created_at) VALUES (?,?,?)",
                (node_id, asset_id, now_iso()))
        except sqlite3.IntegrityError:
            pass

    def list_anchors(self, task_id):
        return self._rows(
            """SELECT an.node_id, an.asset_id FROM anchors an
               JOIN exp_nodes n ON n.id=an.node_id WHERE n.task_id=?""", (task_id,))

    def get_anchored_assets(self, node_id):
        return self._rows(
            """SELECT a.* FROM anchors an JOIN assets a ON a.id=an.asset_id
               WHERE an.node_id=? ORDER BY a.kind, a.value""", (node_id,))

    def list_anchored_nodes(self, task_id, asset_id):
        return [self._node(r) for r in self._rows(
            """SELECT n.* FROM anchors an JOIN exp_nodes n ON n.id=an.node_id
               WHERE an.asset_id=? AND n.task_id=? ORDER BY n.created_at ASC""",
            (asset_id, task_id))]

    def claim_pending_intent(self, task_id):
        """Atomically claim the oldest pending intent for a task."""
        with self._lock:
            row = self._row(
                """SELECT * FROM exp_nodes WHERE task_id=? AND kind='intent'
                   AND status='pending' ORDER BY created_at ASC, id ASC LIMIT 1""",
                (task_id,))
            if not row:
                return None
            cur = self._conn.execute(
                """UPDATE exp_nodes SET status='running', updated_at=?
                   WHERE id=? AND status='pending'""",
                (now_iso(), row["id"]))
            self._conn.commit()
            if cur.rowcount != 1:
                return None
        return self.get_node(row["id"])

    # ── assets ──────────────────────────────────────────────────
    def _asset(self, row):
        if not row:
            return None
        row["data"] = _loads(row["data"], {})
        return row

    def find_asset(self, dedup_key):
        return self._asset(self._row("SELECT * FROM assets WHERE dedup_key=?", (dedup_key,)))

    def get_asset(self, asset_id):
        return self._asset(self._row("SELECT * FROM assets WHERE id=?", (asset_id,)))

    def insert_asset(self, company, kind, value, parent_id, dedup_key, data=None):
        asset_id = new_id("asset")
        ts = now_iso()
        self._exec(
            """INSERT INTO assets (id, company, kind, value, parent_id, dedup_key, data,
               created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)""",
            (asset_id, company or "default", kind, value, parent_id, dedup_key,
             _dumps(data or {}), ts, ts))
        return self.get_asset(asset_id)

    def update_asset(self, asset_id, data=None, parent_id=None, value=None):
        fields = {"updated_at": now_iso()}
        if data is not None:
            fields["data"] = _dumps(data)
        if parent_id is not None:
            fields["parent_id"] = parent_id
        if value is not None:
            fields["value"] = value
        cols = ", ".join(f"{k}=?" for k in fields)
        self._exec(f"UPDATE assets SET {cols} WHERE id=?", (*fields.values(), asset_id))
        return self.get_asset(asset_id)

    def list_assets(self, company=None, task_id=None):
        sql = """
            SELECT a.*,
              (SELECT COUNT(DISTINCT n.id) FROM anchors an
                 JOIN exp_nodes n ON n.id=an.node_id
                 WHERE an.asset_id=a.id AND n.kind='intent'
                   AND n.status IN ('done','failed','skipped')) AS intents_tested,
              (SELECT COUNT(*) FROM anchors an
                 JOIN exp_nodes n ON n.id=an.node_id
                 WHERE an.asset_id=a.id AND n.kind='finding') AS findings
            FROM assets a WHERE 1=1
        """
        params = []
        if company:
            sql += " AND a.company=?"
            params.append(company)
        if task_id:
            sql += (" AND a.id IN (SELECT asset_id FROM anchors an JOIN exp_nodes n "
                    "ON n.id=an.node_id WHERE n.task_id=?)")
            params.append(task_id)
        sql += " ORDER BY a.kind, a.value"
        return [self._asset(r) for r in self._rows(sql, params)]

    # ── traffic / evidence ──────────────────────────────────────
    def _traffic(self, row):
        if not row:
            return None
        row["req_headers"] = _loads(row["req_headers"], {})
        row["resp_headers"] = _loads(row["resp_headers"], {})
        return row

    def add_traffic(self, task_id=None, source="http_fetch", method="GET", url="",
                    req_headers=None, req_body="", status=None, resp_headers=None,
                    resp_body="", note=""):
        traffic_id = new_id("tr")
        ts = now_iso()
        self._exec(
            """INSERT INTO traffic (id, task_id, source, method, url, req_headers, req_body,
               status, resp_headers, resp_body, note, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (traffic_id, task_id, source, method, url, _dumps(req_headers or {}),
             req_body or "", status, _dumps(resp_headers or {}), resp_body or "",
             note or "", ts))
        return self.get_traffic(traffic_id)

    def get_traffic(self, traffic_id):
        return self._traffic(self._row("SELECT * FROM traffic WHERE id=?", (traffic_id,)))

    def list_traffic(self, task_id=None, limit=200):
        if task_id:
            return [self._traffic(r) for r in self._rows(
                "SELECT * FROM traffic WHERE task_id=? ORDER BY created_at DESC LIMIT ?",
                (task_id, int(limit)))]
        return [self._traffic(r) for r in self._rows(
            "SELECT * FROM traffic ORDER BY created_at DESC LIMIT ?", (int(limit),))]

    def add_evidence(self, finding_id, traffic_id=None, quote="", note=""):
        evidence_id = new_id("ev")
        self._exec(
            """INSERT INTO evidence (id, finding_id, traffic_id, quote, note, created_at)
               VALUES (?,?,?,?,?,?)""",
            (evidence_id, finding_id, traffic_id, quote or "", note or "", now_iso()))
        return self._row("SELECT * FROM evidence WHERE id=?", (evidence_id,))

    def list_evidence(self, finding_id):
        return self._rows(
            "SELECT * FROM evidence WHERE finding_id=? ORDER BY created_at ASC",
            (finding_id,))

    # ── activities ──────────────────────────────────────────────
    def add_activity(self, task_id, kind, actor, message, data=None):
        ts = now_iso()
        cur = self._exec(
            """INSERT INTO activities (task_id, kind, actor, message, data, created_at)
               VALUES (?,?,?,?,?,?)""",
            (task_id, kind or "info", actor or "system", message or "",
             _dumps(data or {}), ts))
        return cur.lastrowid

    def list_activities(self, task_id, after_id=None, limit=200):
        sql = "SELECT * FROM activities WHERE task_id=?"
        params = [task_id]
        if after_id is not None:
            sql += " AND id>?"
            params.append(int(after_id))
        sql += " ORDER BY id ASC LIMIT ?"
        params.append(int(limit))
        rows = self._rows(sql, params)
        for r in rows:
            r["data"] = _loads(r["data"], {})
        return rows

    def latest_activity_id(self, task_id):
        row = self._row("SELECT MAX(id) AS max_id FROM activities WHERE task_id=?",
                        (task_id,))
        return int(row["max_id"] or 0) if row else 0
