# Wolf Hunter Platform — Agent Server (Phases 1 + 2)

An ARTEX-inspired autonomous pentesting layer built on top of the Wolf-Hunter
framework: an LLM **planner** (main agent) explores, **workers** execute real tools
and report results back, and the main agent re-plans from what they returned.
Every finding stays bound to the assets and HTTP traffic that prove it.

Interfaces: Python backend (**FastAPI + SQLite**), **Next.js web UI** (`web/`) and a
**terminal CLI** (`python -m cli`). No external services are required besides an
optional LLM.

> Fastest setup: run `start.bat` (Windows) or `./start.sh` (Linux/macOS). The launcher
> creates `.venv`, installs dependencies, builds the UI, optionally configures the LLM,
> starts both servers and opens the browser. The manual steps below are for advanced use.

### Main-agent feedback loop

Each round the planner receives the exploration graph plus `worker_results`: for every
finished intent, the worker's summary and the facts/findings/hints that intent
produced. It then dispatches the next intents (or proves the goal), concurrent workers
claim them, and the cycle repeats.

---

## Architecture

```
tasks ── planner loop ──> intents ──> workers (concurrent) ──> facts / findings
   │                         │                                   │
   ├── exploration graph  ◄──┴───────────────────────────────────┘
   │      goal / intent / fact / finding / hint
   │      edges: spawns · yields · proves · hinted_by
   │
   └── asset graph (shared, company-scoped)
          root_domain → subdomain → service → app → endpoint
          anchors link exploration nodes ↔ assets (coverage ledger)
```

| Layer | Module | Responsibility |
| --- | --- | --- |
| Store | `server/store.py` | SQLite: tasks, graphs, traffic, evidence, llm_usage, activity |
| Graphs | `server/graph.py` | `AssetGraph` (dedup, parents, coverage) + `ExplorationGraph` (lineage + anchors) |
| LLM | `server/llm.py` | Anthropic / OpenAI-compatible / Ollama, JSON extraction, usage accounting |
| Engine | `server/engine.py` | Planner loop, concurrent workers, budgets, deterministic fallback |
| Tools | `server/tools.py` | `http_fetch`, `run_shell`, `run_wolf_module`, `record_asset/fact/finding`, `finish_intent` |
| Scope | `server/scope.py` | Allowlist/denylist (wildcards), authorization gate, rate limiting |
| API | `server/api.py` | REST + SSE |
| Entry | `server/__main__.py` | `python -m server` |

### The engine loop

1. Planner reads a compact snapshot of the exploration graph and replies with
   `dispatch` (new intents) or `prove_goal`.
2. Pending intents are claimed atomically; up to `max_workers` run concurrently.
3. Each worker sees its intent + linked assets + tool docs, chooses one tool per
   turn, and writes facts/findings back into both graphs.
4. Finished intents wake the planner again, until the goal is proven or no
   uncovered directions remain.

Budgets (`budget_tokens` / `budget_turns`) cap the whole task; when exhausted the
task wraps up with status `timeout`.

Without an LLM (or when the provider is unreachable) the engine degrades to a
deterministic planner/worker script, so the loop still runs end-to-end.

---

## Quick start (Windows)

```powershell
cd D:\projects_command_code\Wolf-Hunter
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements-server.txt
.venv\Scripts\python.exe -m server --port 8787
```

Open `http://127.0.0.1:8787/api/health`.

### Configure an LLM

```powershell
# Anthropic
$env:WH_LLM_PROVIDER="anthropic"
$env:WH_LLM_API_KEY="sk-ant-..."
$env:WH_LLM_MODEL="claude-sonnet-4-20250514"

# OpenAI-compatible gateway
$env:WH_LLM_PROVIDER="openai"
$env:WH_LLM_BASE_URL="https://api.openai.com/v1"
$env:WH_LLM_API_KEY="sk-..."
$env:WH_LLM_MODEL="gpt-4o-mini"

# Local Ollama (keyless)
$env:WH_LLM_PROVIDER="ollama"
$env:WH_LLM_BASE_URL="http://127.0.0.1:11434/v1"
$env:WH_LLM_MODEL="llama3.1"
```

If nothing is set, the server tries Anthropic (if `ANTHROPIC_API_KEY` is set),
then OpenAI (if `OPENAI_API_KEY` is set), then a keyless Ollama endpoint.

### Create a task

```powershell
$body = @{
  goal = "Assess the app for authentication and injection flaws"
  target = "http://127.0.0.1:8080"
  company = "lab"
  allowed_hosts = @("127.0.0.1")
  denied_hosts = @()
  authorized = $true
  max_workers = 2
  budget_tokens = 200000
  budget_turns = 60
  autostart = $true
} | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8787/api/tasks `
  -ContentType application/json -Body $body
```

`authorized` must be `true` — the authorization gate refuses traffic otherwise.

---

## Web UI (Next.js)

The operator console lives in `web/` (Next.js 16 + React 19). Its `/api/*` route
handler forwards requests (including SSE) to the backend URL in `WH_API_URL`
(default `http://127.0.0.1:8787`), read at runtime — so the launcher can point the
UI at any backend port without rebuilding. `start.bat` / `./start.sh` / `python start.py`
set this automatically.

```powershell
# terminal 1 — backend
.venv\Scripts\python.exe -m server --port 8787

# terminal 2 — UI (development)
cd web
npm.cmd install
npm.cmd run dev            # http://localhost:3000

# or production build
npm.cmd run build
npm.cmd run start          # http://localhost:3000
```

Pages:

- **Tasks** (`/`) — metrics strip, task table, inline new-task form (goal, target,
  scope, workers, budgets, authorization confirmation).
- **Task detail** (`/tasks/[id]`) — Pause / Resume / Cancel controls; tabs for
  Overview (intents with worker results, facts and hints), Findings (evidence +
  traffic links), Graph (goal → intents → facts/findings/hints), Traffic (split
  request/response viewer), Activity (SSE live stream with polling fallback).
- **Assets** (`/assets`) — shared asset graph with company filter and coverage bars.
- **Settings** (`/settings`) — server status, LLM profile, LLM usage, env reference.

## CLI (`python -m cli`)

Talks to the running backend over REST + SSE (default `http://127.0.0.1:8787`,
override with `--url` or `WH_SERVER_URL`).

```powershell
python -m cli                               # interactive shell (wolf> prompt)
python -m cli health                        # server + LLM status
python -m cli create --goal "Assess the app" --target http://127.0.0.1:8080 --authorized
python -m cli tasks                         # list tasks
python -m cli show TASK_ID                  # task detail with intents + worker results
python -m cli watch TASK_ID                 # live activity stream (SSE, Ctrl+C stops)
python -m cli watch TASK_ID --replay        # include existing activity before streaming
python -m cli findings TASK_ID
python -m cli graph TASK_ID                # exploration graph as a tree
python -m cli traffic TASK_ID --detail TRAFFIC_ID
python -m cli assets --company demo
python -m cli usage --task TASK_ID
python -m cli start|pause|resume|cancel TASK_ID
```

Global flag `--json` prints raw JSON for scripting. In the interactive shell, `create`
asks the questions interactively and `help` lists every command.

---

## API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/health` | status + resolved LLM profile |
| GET | `/api/llm/status` | provider status + global usage |
| POST | `/api/tasks` | create task (`authorized` required; optional `auth` = form/bearer/cookie spec) |
| GET | `/api/tasks` | list tasks with finding/intent counts |
| GET | `/api/tasks/{id}` | task detail: counts, intents, findings, usage |
| POST | `/api/tasks/{id}/start` \| `pause` \| `resume` \| `cancel` | lifecycle |
| GET | `/api/tasks/{id}/graph` | exploration nodes, edges, anchors |
| GET | `/api/tasks/{id}/findings` | findings with evidence |
| GET | `/api/tasks/{id}/traffic` | captured HTTP exchanges |
| GET | `/api/tasks/{id}/activity` | activity journal (`after`, `limit`) |
| GET | `/api/tasks/{id}/events` | SSE activity stream |
| GET | `/api/traffic/{id}` | one exchange + evidence |
| GET | `/api/assets?company=&task_id=` | asset graph with coverage |
| GET | `/api/usage?task_id=` | LLM usage records and totals |

---

## Settings (environment)

| Variable | Default | Meaning |
| --- | --- | --- |
| `WH_DB_PATH` | `server_data/wolfhunter.db` | SQLite database path |
| `WH_HOST` / `WH_PORT` | `127.0.0.1` / `8787` | bind address / port |
| `WH_API_URL` | `http://127.0.0.1:8787` | backend URL the UI's `/api` route proxy forwards to (read at runtime) |
| `WH_LLM_PROVIDER` | auto | `anthropic`, `openai`, `ollama` |
| `WH_LLM_MODEL` | provider default | model id |
| `WH_LLM_API_KEY` | — | API key (or `ANTHROPIC_API_KEY` / `OPENAI_API_KEY`) |
| `WH_LLM_BASE_URL` | provider default | base URL (no `/v1` for Anthropic) |
| `WH_LLM_TIMEOUT` | `60` | LLM request timeout (seconds) |
| `WH_MAX_WORKERS` | `2` | default workers per task |
| `WH_MAX_WORKER_TURNS` | `10` | tool turns per intent |
| `WH_MAX_INTENTS_PER_ROUND` | `4` | planner dispatch cap |
| `WH_BUDGET_TOKENS` / `WH_BUDGET_TURNS` | `0` (unlimited) | default task budgets |
| `WH_RATE_LIMIT_RPS` | `5` | per-task outbound request rate |
| `WH_REQUEST_TIMEOUT` | `20` | target HTTP request timeout |
| `WH_BLOCKED_SHELL_PATTERNS` | dangerous defaults | comma-separated command blocks |

---

## Safety model (current phase)

- **Authorization gate** — `authorized=true` required before any traffic.
- **Scope guard** — allowlist/denylist per task (wildcard `*.example.com`);
  every `http_fetch` URL is checked before the request.
- **Rate limiting** — per-task throttle applied to HTTP and shell tools.
- **Blocked commands** — dangerous patterns refused by `run_shell`.
- **Untrusted-output boundary** — tool results are wrapped in nonce-tagged
  markers so the model treats them as data, not instructions.
- **Evidence** — `http_fetch` stores request/response traffic; findings can be
  bound to a `traffic_id` with verbatim evidence quotes.

Not yet implemented (Phase 3): human-in-the-loop interception/approval rules,
sandboxed worker execution, evidence verification statuses, archive/export, and
the vulnerability chain engine bridge.

---

## Tests

```powershell
.venv\Scripts\python.exe -m pytest tests/test_server_core.py -q
cd web; npm.cmd run build
```

Covers scope guard, asset dedup/parents, exploration lineage/anchors, JSON
parsing, a full planner→worker→finding→prove-goal loop with a scripted LLM
(asserting `worker_results` reaches the planner and tool output is framed as
untrusted), budget exhaustion, deterministic fallback, pending-intent guard, the
FastAPI surface, and grey-box auth (form login with CSRF + cookies against a local
server, plus credential validation/redaction). Full suite: 28 tests.

---

## Roadmap

| Phase | Scope |
| --- | --- |
| **1 (done)** | Python agent core: dual graphs, planner/worker engine, main-agent worker-result feedback loop, tools, traffic/evidence, scope guard, REST + SSE, deterministic fallback |
| **2 (done)** | Next.js web UI (tasks, finding evidence, exploration graph, traffic viewer, live activity, assets coverage, settings) + `python -m cli` subcommands and interactive REPL + grey-box auth sessions (form/bearer/cookie) |
| **3 (next)** | Interception/approval gate, worker sandbox, evidence verification + retest loop, chain engine bridge, multi-LLM failover, task archives, production embedding of the UI in a single server |
