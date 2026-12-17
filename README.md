# 🐺 Wolf Hunter

**Full Web Application Security Testing Framework + Autonomous Agent Platform**

*Automated reconnaissance, scanning, vulnerability chaining, and LLM-driven planner/worker testing for authorized penetration testing.*

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Next.js](https://img.shields.io/badge/UI-Next.js%2016-black)
![Backend](https://img.shields.io/badge/Backend-FastAPI%20%2B%20SQLite-teal)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Educational-yellow)

## Legal Disclaimer — Read This First

> **Wolf Hunter is provided for EDUCATIONAL and AUTHORIZED SECURITY TESTING PURPOSES ONLY.**

**USE THIS TOOL AT YOUR OWN RISK.** By downloading, installing, or running Wolf Hunter, you agree that:

1. You will **only** use it against systems you **own** or for which you have **explicit, written authorization** to test.
2. You are solely responsible for your actions and for complying with all applicable **local, state, national, and international laws**.
3. Unauthorized scanning, access, or exploitation of computer systems is **illegal** and may result in criminal and civil penalties.
4. This project is intended for **study, research, and lab practice** (e.g. your own VMs, intentionally vulnerable apps like DVWA, `testphp.vulnweb.com`, `scanme.nmap.org`).
5. The authors and contributors provide this software **"AS IS", without warranty of any kind**, and assume **no liability** for any misuse, damage, or legal consequences arising from its use.

**If you do not agree with these terms, do not use this tool.**

## Table of Contents

- [Features](#features)
- [What's New — Platform Additions](#whats-new--platform-additions)
- [Requirements](#requirements)
- [Download / Clone](#download--clone)
- [Step-by-Step Install & Setup](#step-by-step-install--setup)
- [Environment Variables](#environment-variables)
- [How the Autonomous Agent Works](#how-the-autonomous-agent-works)
- [Using the Web UI](#using-the-web-ui)
- [Using the Platform CLI](#using-the-platform-cli)
- [Platform API Reference](#platform-api-reference)
- [Scanner CLI Usage](#scanner-cli-usage)
- [Scanner Command-Line Options](#scanner-command-line-options)
- [Output & Reports](#output--reports)
- [Project Structure](#project-structure)
- [Safety & Scope Controls](#safety--scope-controls)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)
- [License](#license)

## Features

Wolf Hunter now has **two layers** that share the same framework:

**Original scanner framework (CLI)**

- **Adaptive scan orchestration** — quick / standard / deep modes that tailor which modules run to the detected target.
- **Black-box & grey-box testing** — unauthenticated full-depth pentest, or authenticated (multi-role) testing using supplied credentials/tokens.
- **~30 testing modules**, including:
  - Reconnaissance, port & network scanning, tech/CMS detection
  - SQL injection, XSS, CSRF, file-upload, JWT, and advanced injection testing
  - Authentication & access-control testing, brute forcing, business-logic checks
  - SSL/TLS auditing, config auditing, subdomain takeover, OWASP Top 10 checks
  - SAST / DAST / IAST / SCA analyzers and container scanning
- **Chain intelligence engine** — correlates findings, builds a knowledge/attack graph, and scores vulnerability chains.
- **OAST / blind vulnerability testing** with a built-in callback server (blind SSRF/XXE/RCE).
- **Scope guard + authorization gate** — allowlist/denylist, rate limiting, and safety profiles (`safe` / `normal` / `aggressive`).
- **Rich terminal UI** plus optional **HTML reports**.
- **Wraps popular tools** (nmap, nuclei, sqlmap, ffuf, nikto, wpscan, and more) with graceful fallbacks when a tool is missing.

**Autonomous agent platform (backend + web UI + CLI)**

- **Main-agent feedback loop** — an LLM **planner** dispatches testing **intents**; concurrent **workers** execute them with real tools and report results (summary + facts + findings + hints); the planner reads those results and plans the next round until the goal is proven.
- **Dual graph** — a shared, company-scoped **asset graph** (root domain → subdomain → service → app → endpoint, deduplicated) and a per-task **exploration graph** (goal / intent / fact / finding / hint, with lineage edges and anchors).
- **Evidence and traffic capture** — every worker `http_fetch` is stored as traffic (request/response headers + bodies); findings can be bound to a `traffic_id` with verbatim evidence quotes.
- **Worker tools** — `http_fetch`, `run_shell`, `run_wolf_module` (runs the existing Wolf-Hunter modules), `record_asset`, `record_fact`, `record_finding`, `finish_intent`.
- **Grey-box authentication** — optional form login (`--auth-type form --login-url ... --username ... --password ...`; hidden CSRF fields are collected automatically and cookies are reused by every worker request), bearer token or cookie header.
- **Autonomy with brakes** — authorization gate, per-task scope allowlist/denylist, rate limiting, blocked shell patterns, token/turn budgets, pause/resume/cancel, untrusted-tool-output framing.
- **Graceful fallback** — if no LLM is configured or the provider is unreachable, a deterministic planner/worker script still runs the full loop.
- **Next.js operator console** — tasks dashboard, task detail (overview, findings, graph, traffic, live activity), asset coverage, settings.
- **Terminal CLI** — `python -m cli` with subcommands, `--json` output, live `watch` stream and an interactive `wolf>` REPL.

## What's New — Platform Additions

The original scanner CLI (`wolf_hunter.py`, `core/`, `modules/`, `reporting/`) is unchanged and keeps working as before. The following was added on top:

| Area | Added / Updated |
| --- | --- |
| Backend | `server/` package (11 files): FastAPI app + SSE, SQLite store, dual-graph layer, LLM client (Anthropic / OpenAI-compatible / Ollama), prompts, worker tool set, task engine (planner loop + concurrent workers + budgets + fallback), per-task scope guard, settings |
| Main-agent loop | `server/graph.py` `overview()` now includes `worker_results` (worker summary + facts/findings/hints per finished intent); planner prompt updated to re-plan from worker results; new test asserts the planner receives them |
| Grey-box auth | `server/auth.py`: form login (auto-collects hidden CSRF fields, stores cookies), bearer-token and cookie sessions; engine sets up the session once per task, `http_fetch` reuses it, login is recorded as traffic (password redacted), auth status reaches the planner; credentials are redacted in every API response |
| API additions | Task detail now includes `facts` and `hints`; task list includes `intents_total` / `intents_done`; activity endpoint returns `last_id` for live streaming; task create accepts an `auth` object (form/bearer/cookie) |
| CLI | `cli/` package (4 files): REST+SSE client, rich renderers, subcommands + interactive REPL (`python -m cli`) |
| Web UI | `web/` Next.js 16 + React 19 app: `/` tasks dashboard + create form, `/tasks/[id]` detail with Overview / Findings / Graph / Traffic / Activity (live SSE), `/assets` coverage view, `/settings` status/LLM/usage |
| Design system | `.commandcode/design/design-system.md` + `design-system.html`; tokens live in `web/src/app/globals.css`; contrast check passes with 0 FAIL / 0 WARN |
| Tests | `tests/test_server_core.py` (11 tests: scope, graphs, JSON parsing, full loop with worker-result feedback, budgets, pending-intent guard, deterministic fallback, FastAPI surface, grey-box form login against a local server, auth validation/redaction). Full suite: **28 passed** |
| Docs / config | `docs/PLATFORM.md`, `.env.example`, `requirements-server.txt`, updated `.gitignore` (server data, node_modules, .next) and this README |
| Data directory | `server_data/` is auto-created for the SQLite database (`wolfhunter.db`) and is git-ignored |

## Requirements

- **Python:** 3.10 or newer (tested on 3.13) with `pip`.
- **Node.js:** 20.9 or newer (22 LTS recommended) with `npm` — needed for the web UI only (Next.js 16).
- **OS:** Windows, Linux or macOS. The original scanner tooling (and `setup.sh` auto-install of external tools) targets Kali/Debian Linux; the platform layer runs anywhere.
- **LLM (optional):** an API key for Anthropic or an OpenAI-compatible provider, or a local Ollama server. Without one, the deterministic fallback runs.
- **Python packages:** platform needs `fastapi`, `uvicorn`, `requests`, `rich` (plus the scanner packages `pyfiglet`, `beautifulsoup4`, `python-nmap`, `jinja2`, `lxml`). All are listed in `requirements-server.txt`, which includes `requirements.txt`.
- **External security tools (optional, for the scanner and `run_wolf_module`):**
  `nmap`, `nikto`, `gobuster`, `sqlmap`, `hydra`, `nuclei`, `ffuf`, `sslscan`, `whatweb`, `wpscan`, and more. Wolf Hunter skips tests whose tools are missing.

## Download / Clone

```bash
git clone https://github.com/rahisaqib/wolf-hunter.git
cd wolf-hunter
```

Don't have git? Install it first (`sudo apt update && sudo apt install -y git` on Debian/Kali) or download the ZIP from GitHub (**Code → Download ZIP**) and extract it.

On Windows (PowerShell), for example:

```powershell
cd D:\projects_command_code
git clone https://github.com/rahisaqib/Wolf-Hunter.git
cd Wolf-Hunter
```

## Step-by-Step Install & Setup

Commands are shown for **Windows PowerShell** and **Linux/macOS bash**. Run every command from the repository root (`Wolf-Hunter/`) unless a step says otherwise.

### Step 1 — Check prerequisites

Windows PowerShell:

```powershell
python --version        # need 3.10+
node --version          # need 20.9+ (web UI)
npm.cmd --version
```

Linux/macOS:

```bash
python3 --version
node --version
npm --version
```

> Windows note: if `python --version` opens the Microsoft Store or says "Python was not found", the WindowsApps shim is intercepting it. Use the full interpreter path from `Get-Command python -All` (for example `C:\Users\<you>\AppData\Local\Programs\Python\Python313\python.exe`) to create the venv; the venv's own `python.exe` then works everywhere below.

### Step 2 — Create a Python virtual environment and install dependencies

Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements-server.txt
```

Linux/macOS:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-server.txt
```

This installs the platform dependencies (FastAPI, uvicorn, pytest, httpx) and the scanner dependencies (`requirements.txt` was already included). If you only want the original scanner CLI dependencies, use `pip install -r requirements.txt` instead.

### Step 3 — (Optional) Configure an LLM

Without configuration the engine tries Anthropic (if `ANTHROPIC_API_KEY` is set), then OpenAI (if `OPENAI_API_KEY` is set), then a keyless Ollama endpoint at `http://127.0.0.1:11434/v1`. If that provider is unreachable, the deterministic fallback still completes the loop.

Pick one and export the variables in the **same terminal where you will start the server**:

**Anthropic (Claude)**

```powershell
$env:WH_LLM_PROVIDER="anthropic"
$env:WH_LLM_API_KEY="sk-ant-..."
$env:WH_LLM_MODEL="claude-sonnet-4-20250514"
```

```bash
export WH_LLM_PROVIDER=anthropic
export WH_LLM_API_KEY=sk-ant-...
export WH_LLM_MODEL=claude-sonnet-4-20250514
```

**OpenAI or any OpenAI-compatible gateway** (base URL ends in `/v1`)

```powershell
$env:WH_LLM_PROVIDER="openai"
$env:WH_LLM_BASE_URL="https://api.openai.com/v1"
$env:WH_LLM_API_KEY="sk-..."
$env:WH_LLM_MODEL="gpt-4o-mini"
```

```bash
export WH_LLM_PROVIDER=openai
export WH_LLM_BASE_URL=https://api.openai.com/v1
export WH_LLM_API_KEY=sk-...
export WH_LLM_MODEL=gpt-4o-mini
```

**Local Ollama (keyless)**

```powershell
$env:WH_LLM_PROVIDER="ollama"
$env:WH_LLM_BASE_URL="http://127.0.0.1:11434/v1"
$env:WH_LLM_MODEL="llama3.1"
```

```bash
export WH_LLM_PROVIDER=ollama
export WH_LLM_BASE_URL=http://127.0.0.1:11434/v1
export WH_LLM_MODEL=llama3.1
```

> Base URL gotcha: for Anthropic enter the host **without** `/v1` (e.g. `https://api.anthropic.com`; the client appends `/v1/messages`); OpenAI-format providers append `/chat/completions`, so their base URL ends in `/v1` (e.g. `https://api.openai.com/v1`).

### Step 4 — Start the backend server

Windows PowerShell:

```powershell
.venv\Scripts\python.exe -m server --port 8787
```

Linux/macOS:

```bash
.venv/bin/python -m server --port 8787
```

- The server binds to `127.0.0.1:8787` by default. The first start creates `server_data/wolfhunter.db` (SQLite, git-ignored).
- Options: `--host`, `--port`, `--db PATH`.
- Verify in a second terminal:

```powershell
Invoke-RestMethod http://127.0.0.1:8787/api/health
# or: curl http://127.0.0.1:8787/api/health
```

You should see `{"status":"ok","version":"0.1.0","llm":{...}}`. Keep this terminal running.

### Step 5 — Install and start the Web UI (optional but recommended)

Open a **new terminal** at the repository root.

Windows PowerShell (use `npm.cmd` if PowerShell blocks `npm.ps1` scripts):

```powershell
cd web
npm.cmd install
npm.cmd run dev          # development server → http://localhost:3000
```

Linux/macOS:

```bash
cd web
npm install
npm run dev              # development server → http://localhost:3000
```

Production-style run instead:

```powershell
cd web
npm.cmd run build
npm.cmd run start        # http://localhost:3000
```

- The UI proxies `/api/*` to the backend (rewrite target `WH_API_URL`, default `http://127.0.0.1:8787`). If your backend runs on another host/port, set `WH_API_URL` before building/starting the UI, e.g. `$env:WH_API_URL="http://127.0.0.1:8788"`.
- Open **http://localhost:3000**. The sidebar shows "Server online" when the backend is reachable.

### Step 6 — Try the Platform CLI (optional)

Open another terminal at the repository root and talk to the running backend:

```powershell
.venv\Scripts\python.exe -m cli health
.venv\Scripts\python.exe -m cli              # interactive wolf> shell
```

Linux/macOS: replace `.venv\Scripts\python.exe` with `.venv/bin/python`.
Default server URL is `http://127.0.0.1:8787`; override with `--url http://host:port` or `WH_SERVER_URL`.

### Step 7 — Create and follow your first task

**From the Web UI**

1. Open http://localhost:3000 and click **New task**.
2. Fill **Goal** (e.g. "Assess the app for authentication and injection flaws") and **Target URL or IP** (e.g. `http://127.0.0.1:8080`).
3. Optionally set company, additional in-scope hosts (`*.example.test`), out-of-scope hosts, workers, token/turn budgets.
4. Tick **I confirm I am authorized to test this target** and click **Start task**.
5. On the task page use the controls (Pause / Resume / Cancel task) and the tabs: **Overview** (intents + worker results + facts/hints), **Findings** (evidence + captured exchange), **Graph**, **Traffic**, **Activity** (live stream).

**From the CLI**

```powershell
.venv\Scripts\python.exe -m cli create --goal "Assess the local lab app" --target http://127.0.0.1:8080 --company lab --authorized --workers 2
.venv\Scripts\python.exe -m cli watch TASK_ID        # live SSE activity stream, Ctrl+C to stop
.venv\Scripts\python.exe -m cli show TASK_ID
```

**From raw HTTP (curl / PowerShell)**

```powershell
$body = @{
  goal = "Assess the local lab app"
  target = "http://127.0.0.1:8080"
  company = "lab"
  allowed_hosts = @("127.0.0.1")
  denied_hosts = @()
  authorized = $true
  max_workers = 2
} | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8787/api/tasks -ContentType application/json -Body $body
```

The `authorized` flag is mandatory — the authorization gate refuses any task without it. Point tasks only at systems you own or are explicitly authorized to test.

### Step 8 — Run the tests

Backend tests (all scanner + platform tests):

```powershell
.venv\Scripts\python.exe -m pytest tests -q
```

```bash
.venv/bin/python -m pytest tests -q
```

Expected: `28 passed`.

Web UI type-check + production build:

```powershell
cd web
npm.cmd run build
```

### Step 9 — (Optional) Install external scanner tools & scanner setup script

For the original scanner CLI (`wolf_hunter.py`) and the platform's `run_wolf_module` worker tool, install the external tools. On Kali/Debian the included installer handles Python packages and tries to auto-install missing tools:

```bash
chmod +x setup.sh wolf_hunter.py
sudo bash setup.sh
```

What the installer does:

- Installs the required Python packages.
- Checks for ~40 security tools and tries to install any that are missing (apt → pip/pipx → go → git).
- Optionally installs Playwright + Chromium for the headless deep crawler.
- Makes `wolf_hunter.py` executable and creates a `wolfhunter` symlink (when run as root).

Manual Python-only scanner install:

```bash
pip3 install --break-system-packages -r requirements.txt
```

Verify tool availability:

```bash
python3 wolf_hunter.py --check-deps
```

## Environment Variables

Set these in the environment before starting `python -m server` (see `.env.example` for a copy-ready template). The server reads real environment variables; `.env` is documentation only.

| Variable | Default | Meaning |
| --- | --- | --- |
| `WH_HOST` / `WH_PORT` | `127.0.0.1` / `8787` | Backend bind address / port |
| `WH_DB_PATH` | `server_data/wolfhunter.db` | SQLite database path |
| `WH_API_URL` | `http://127.0.0.1:8787` | Backend URL the Next.js server rewrites `/api` to |
| `WH_LLM_PROVIDER` | auto | `anthropic`, `openai`, `ollama` |
| `WH_LLM_MODEL` | provider default | Model id |
| `WH_LLM_API_KEY` | — | API key (falls back to `ANTHROPIC_API_KEY` / `OPENAI_API_KEY`) |
| `WH_LLM_BASE_URL` | provider default | Base URL (no `/v1` suffix for Anthropic) |
| `WH_LLM_TIMEOUT` | `60` | LLM request timeout in seconds |
| `WH_MAX_WORKERS` | `2` | Default concurrent workers per task |
| `WH_MAX_WORKER_TURNS` | `10` | Tool turns per intent |
| `WH_MAX_INTENTS_PER_ROUND` | `4` | Max intents dispatched per planner round |
| `WH_BUDGET_TOKENS` / `WH_BUDGET_TURNS` | `0` | Default task budgets (`0` = unlimited) |
| `WH_REQUEST_TIMEOUT` | `20` | Target HTTP request timeout in seconds |
| `WH_RATE_LIMIT_RPS` | `5` | Per-task outbound request rate |
| `WH_BLOCKED_SHELL_PATTERNS` | dangerous defaults | Comma-separated command substrings refused by `run_shell` |
| `WH_SERVER_URL` | `http://127.0.0.1:8787` | Server URL used by the CLI client |

## How the Autonomous Agent Works

```
task goal
   │
   ▼
main agent / planner ──> dispatch intents ──> workers (concurrent) ──> tools
   ▲                                                       │
   │                                             facts / findings / hints / assets
   │                                                       │
   └──────────── worker_results (summary + produced items) ┘
```

1. **Planner (main agent)** reads a compact snapshot of the exploration graph plus `worker_results` (each finished intent's summary and the facts, findings and hints it produced).
2. It replies with `dispatch` (new intents) or `prove_goal`.
3. Pending intents are claimed atomically; up to `max_workers` run concurrently.
4. Each **worker** receives its intent, linked assets and tool docs, chooses one tool per turn, and writes results back into both graphs.
5. The results return to the main agent as `worker_results`, and it plans the next round. When the goal is proven or no directions remain, the task ends `done`.
6. Budgets (`budget_tokens` / `budget_turns`) cap the whole task; when exhausted the task wraps up as `timeout`.

**Worker tools:** `http_fetch` (scope-checked, throttled, stored as traffic), `run_shell` (blocked-pattern checks), `run_wolf_module` (runs an existing Wolf-Hunter module and records its findings), `record_asset`, `record_fact`, `record_finding` (can bind traffic as evidence), `finish_intent` (optionally suggests next intents).

**Without an LLM** a deterministic planner dispatches baseline recon intents (fetch target root, probe `/robots.txt` and `/sitemap.xml`) and deterministic workers execute them, then the planner proves the goal — so the full loop is testable offline.

## Using the Web UI

Run the UI as in Step 5, open http://localhost:3000.

- **Tasks (`/`)** — metrics strip (tasks, active runs, findings, tokens), task table (status, goal, target, findings, intent progress, created) and an inline **New task** form (goal, target, scope, workers, budgets, optional **Grey-box authentication**, authorization confirmation). Auto-refreshes while runs are active.
- **Task detail (`/tasks/[id]`)** — task goal, target, company, ID, status badge and Pause / Resume / Cancel controls; token and turn usage; result note. Tabs:
  - **Overview** — metric strip and ordered intents with worker results, plus recorded facts and hints.
  - **Findings** — severity, status, endpoint, description, remediation, evidence quotes, and a button to open the bound captured exchange.
  - **Graph** — SVG exploration graph (goal → intents → facts/findings/hints with spawns/yields/proves/hinted_by edges and a legend).
  - **Traffic** — split list/detail view of captured HTTP exchanges (headers and bodies) with bound evidence.
  - **Activity** — live SSE stream with connection indicator and automatic polling fallback.
- **Assets (`/assets`)** — shared asset graph with company filter, coverage bars (intents tested) and finding counts.
- **Settings (`/settings`)** — server status/version, LLM profile status, token usage + recent usage records, environment variable reference.

## Using the Platform CLI

The CLI is a thin client for the running backend (`python -m cli`, default URL `http://127.0.0.1:8787`).

```powershell
.venv\Scripts\python.exe -m cli                       # interactive wolf> shell
.venv\Scripts\python.exe -m cli health
.venv\Scripts\python.exe -m cli create --goal "Assess lab" --target http://127.0.0.1:8080 --authorized
.venv\Scripts\python.exe -m cli watch TASK_ID         # live SSE stream; --replay includes history
.venv\Scripts\python.exe -m cli --json tasks          # raw JSON (flag goes before the subcommand)
```

| Command | Purpose |
| --- | --- |
| `health` | Server + resolved LLM status |
| `tasks` | List tasks with status, findings, intent progress |
| `create --goal G --target T --authorized [--company C] [--in-scope HOST]... [--out-of-scope HOST]... [--workers N] [--budget-tokens N] [--budget-turns N] [--no-start]` | Create (and start) a task |
| `show TASK_ID` | Task detail: counts, intents, worker results, usage |
| `watch TASK_ID [--replay] [--after ID]` | Print task detail, then stream live activity until the task reaches a terminal state |
| `start` / `pause` / `resume` / `cancel TASK_ID` | Task lifecycle controls |
| `findings TASK_ID` | Findings with severity, endpoint, evidence |
| `graph TASK_ID` | Exploration graph as a tree |
| `traffic TASK_ID [--detail TRAFFIC_ID]` | Captured traffic list or one exchange detail |
| `assets [--company C] [--task TASK_ID]` | Asset graph with coverage counts |
| `usage [--task TASK_ID]` | LLM usage records and totals |
| `repl` (or no command) | Interactive shell with the same commands plus `create` prompts, `help`, `clear`, `quit` |

Global options: `--url URL` (or `WH_SERVER_URL`), `--json` (raw JSON output for scripting).

### Grey-box (authenticated) testing

Add `--auth-type` to a `create` command. Every `http_fetch` the workers make reuses the authenticated session.

**Form login** (hidden CSRF fields on the login page are collected automatically):

```powershell
.venv\Scripts\python.exe -m cli create --goal "Grey-box: verify admin access and inventory the authenticated area" --target https://target.example --company lab --authorized --workers 1 --auth-type form --login-url https://target.example/admin/login --username admin --password "your-password"
```

**Bearer token**:

```powershell
.venv\Scripts\python.exe -m cli create --goal "Grey-box API test" --target https://api.example --authorized --auth-type bearer --token "eyJ..."
```

**Cookie header**:

```powershell
.venv\Scripts\python.exe -m cli create --goal "Grey-box test" --target https://target.example --authorized --auth-type cookie --cookie "session=abc123; csrftoken=..."
```

Interactive `wolf>` shell also asks for the grey-box type and (hidden) credentials during `create`. The same options exist in the Web UI's **New task** form (Grey-box authentication: None / Form login / Bearer token / Cookie header), and in the API as an `auth` object:

```json
{"goal": "grey-box", "target": "https://target.example", "authorized": true,
 "auth": {"type": "form", "login_url": "https://target.example/admin/login",
          "username": "admin", "password": "..."}}
```

> The login request is stored as traffic with the password redacted, API responses always redact `password`/`token`/`cookie`, and the session cookies stay local. Plaintext credentials are stored in the local SQLite database (`server_data/wolfhunter.db`) so the engine can re-authenticate; protect that file and only use targets you are authorized to test.
>
> Without an LLM configured, the deterministic fallback still logs in, reuses the session on the target and the post-login page, and records the result as facts/traffic — but it does not run vulnerability modules. Configure an LLM (Step 3) for autonomous authenticated testing.

---

## Platform API Reference

Base URL: `http://127.0.0.1:8787` (UI proxies the same paths under `http://localhost:3000/api/...`).

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Status + resolved LLM profile |
| GET | `/api/llm/status` | LLM profile + global usage |
| POST | `/api/tasks` | Create task (`goal`, `target`, `company`, `allowed_hosts`, `denied_hosts`, `authorized: true`, `max_workers`, `budget_tokens`, `budget_turns`, `autostart`) |
| GET | `/api/tasks` | List tasks with finding/intent counts |
| GET | `/api/tasks/{id}` | Task detail: counts, intents (with summaries), findings, facts, hints, usage |
| POST | `/api/tasks/{id}/start` \| `pause` \| `resume` \| `cancel` | Task lifecycle controls |
| GET | `/api/tasks/{id}/graph` | Exploration nodes, edges, anchors |
| GET | `/api/tasks/{id}/findings` | Findings with evidence |
| GET | `/api/tasks/{id}/traffic` | Captured HTTP exchanges |
| GET | `/api/tasks/{id}/activity?after=&limit=` | Activity journal + `last_id` |
| GET | `/api/tasks/{id}/events` | Server-Sent Events activity stream (`after` parameter) |
| GET | `/api/traffic/{traffic_id}` | One exchange + bound evidence |
| GET | `/api/assets?company=&task_id=` | Asset graph with coverage |
| GET | `/api/usage?task_id=` | LLM usage summary and records |

## Scanner CLI Usage

The original scanner entry point is `wolf_hunter.py`.

### Interactive mode (easiest)

```bash
python3 wolf_hunter.py
```

You'll be prompted for the target, testing type (black-box/grey-box), scan mode, brute force, exploitation, and you must accept the disclaimer before anything runs.

### Command-line mode

```bash
# Quick scan
python3 wolf_hunter.py -t http://example.com

# Deep scan
python3 wolf_hunter.py -t http://example.com -m deep

# With brute forcing enabled and an authorization assertion
python3 wolf_hunter.py -t http://example.com --brute-force --authorized

# If you installed the symlink (root install)
wolfhunter -t http://example.com -m standard
```

> 💡 **Practice safely:** point it at your own lab, or public test targets such as `http://testphp.vulnweb.com` and `http://scanme.nmap.org`.

## Scanner Command-Line Options

| Option | Description |
| --- | --- |
| `-t, --target` | Target URL or IP address |
| `-m, --mode` | Scan mode: `quick`, `standard` (default), `deep` |
| `--brute-force` | Enable brute-force testing |
| `--exploit` | Enable exploitation attempts |
| `-o, --output` | Output directory for reports |
| `-v, --verbose` | Show every external command live + phase trace |
| `--check-deps` | Check tool availability and exit |
| `--no-adaptive` | Run every module regardless of target type |
| `--html-report` | Also generate an HTML report file |
| `--testing-mode` / `--box` | `blackbox`, `greybox`, or `auto` (default) |
| `--auth-config` | Path to a JSON/YAML auth spec (multi-role) |
| `--login-url` / `--username` / `--password` | Quick single-role form auth |
| `--auth-type` | `form` (default), `bearer`, `basic`, `cookie` |
| `--token` | Bearer token (with `--auth-type bearer`) |
| `--oast-host` / `--oast-port` | Callback host/port for blind (OAST) testing |
| `--no-oast` | Disable out-of-band blind testing |
| `--safety-profile` | `safe`, `normal` (default), `aggressive` |
| `--in-scope` / `--out-of-scope` | Allow/deny hosts (repeatable) |
| `--rate-limit` | Max requests per second |
| `--authorized` | Assert you are authorized to test the target |

## Output & Reports

- Scanner results are written to `wolf_hunter_reports/<target>_<timestamp>/` by default (or your `-o` directory).
- A **terminal report** is always shown; add `--html-report` for an HTML file.
- Platform results live in `server_data/wolfhunter.db` (tasks, graphs, traffic, evidence, usage) and are exposed through the UI, CLI and API.
- Report/result folders and `server_data/` are **git-ignored** so scan data stays local and isn't accidentally committed.

## Project Structure

```
wolf-hunter/
├── wolf_hunter.py          # Scanner CLI entry point (original framework)
├── config.py               # Scanner config, tool paths, OWASP mapping
├── banner.py               # Scanner banner, disclaimer, UI helpers
├── setup.sh                # Scanner installer (Python deps + security tools)
├── requirements.txt        # Scanner Python dependencies
├── requirements-server.txt # Platform dependencies (includes requirements.txt + FastAPI/uvicorn/pytest/httpx)
├── .env.example            # Platform environment variable reference
├── server/                 # Autonomous agent platform backend
│   ├── __main__.py         # python -m server entry point
│   ├── settings.py         # WH_* environment settings + LLM resolution
│   ├── scope.py            # Per-task allowlist/denylist, throttle, authorization gate
│   ├── store.py            # SQLite schema + persistence (tasks, graphs, traffic, evidence, usage, activity)
│   ├── graph.py            # AssetGraph + ExplorationGraph (dual graph, anchors, worker_results overview)
│   ├── llm.py              # Anthropic / OpenAI-compatible / Ollama client + JSON parser
│   ├── prompts.py          # Planner & worker system prompts + untrusted-output framing
│   ├── tools.py            # Worker tools (http_fetch, run_shell, run_wolf_module, record_*, finish_intent)
│   ├── engine.py           # EngineManager: planner loop, concurrent workers, budgets, fallback
│   └── api.py              # FastAPI REST + SSE API
├── cli/                    # Platform terminal interface
│   ├── __main__.py         # python -m cli subcommands + REPL
│   ├── client.py           # REST + SSE client
│   └── render.py           # rich tables, tree, panels
├── web/                    # Next.js 16 + React 19 operator console
│   ├── package.json / next.config.mjs / tsconfig.json
│   └── src/
│       ├── app/            # layout, globals.css, page.tsx, tasks/[id], assets, settings
│       ├── components/     # dashboard, task-detail, activity-feed, graph-view, traffic-panel,
│       │                   # findings-panel, create-task-form, badges, nav, icons, server-status
│       └── lib/            # api.ts (types + fetchers), format.ts
├── core/                   # Scanner orchestration, scope guard, chain engine, reasoning
├── modules/                # ~30 scanner testing modules (also runnable by platform workers)
├── reporting/              # Scanner terminal / HTML / chain reporters
├── wordlists/              # Bundled wordlists
├── docs/PLATFORM.md        # Platform architecture, API, UI and CLI reference
├── tests/                  # Scanner tests + test_server_core.py (platform tests)
└── .commandcode/design/    # Design tokens spec + visual preview
```

## Safety & Scope Controls

**Scanner CLI**

- **Authorization gate** — you must pass `--authorized` (or confirm interactively) before any traffic is sent.
- **Scope guard** — `--in-scope` / `--out-of-scope` allow/deny lists (denylist always wins).
- **Safety profiles** — `safe` (non-destructive), `normal` (balanced), `aggressive` (fast).
- **Rate limiting** — throttle requests per second with `--rate-limit`.

**Agent platform**

- **Authorization gate** — task creation requires `authorized: true`; tasks without it are refused with HTTP 403.
- **Scope guard** — per-task allowlist/denylist (`*.example.com` wildcards; denylist wins). Every `http_fetch` URL is checked before the request; the target host is always included in scope.
- **Rate limiting** — per-task outbound throttle (`WH_RATE_LIMIT_RPS`, default 5 req/s) applied to HTTP and shell tools.
- **Blocked commands** — dangerous shell patterns rejected by `run_shell` (`WH_BLOCKED_SHELL_PATTERNS`).
- **Budgets** — token and turn caps; tasks wrap up as `timeout` when exhausted.
- **Control** — pause, resume and cancel are available in UI, CLI and API.
- **Untrusted-output boundary** — tool results are wrapped in nonce-tagged `<untrusted_tool_output>` markers so the model treats them as data, not instructions.
- **Evidence** — captured traffic is stored with findings; evidence quotes can be bound to a finding's `traffic_id`.

Not yet implemented (Phase 3): human-in-the-loop interception/approval rules, sandboxed worker execution, evidence verification statuses/retest loop, task archives and single-binary UI embedding.

Please keep these controls enabled and never widen scope beyond what you're authorized to test.

## Troubleshooting

**Setup**

- **`pip install` fails with "externally managed environment"** → use `pip3 install --break-system-packages -r requirements.txt`, or use the virtualenv steps above.
- **Windows: `python` says "Python was not found"** → the WindowsApps shim is intercepting it. Locate the real interpreter with `Get-Command python -All` and create the venv with its full path; then use `.venv\Scripts\python.exe` for everything.
- **PowerShell: "npm.ps1 cannot be loaded because running scripts is disabled"** → use `npm.cmd` instead of `npm` (e.g. `npm.cmd install`, `npm.cmd run dev`), or run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.
- **Port already in use** → start the backend on another port (`.venv\Scripts\python.exe -m server --port 8788`), point the UI at it with `WH_API_URL=http://127.0.0.1:8788`, and use `--url http://127.0.0.1:8788` for the CLI.
- **Many scanner tools show as missing** → run `sudo bash setup.sh` on Kali/Debian, or install them via `apt`. Missing tools are simply skipped.

**Platform**

- **UI says "Cannot reach the platform server"** → make sure the backend is running (terminal 1) and `http://127.0.0.1:8787/api/health` responds; if the backend is on another port, set `WH_API_URL` for the web app.
- **CLI says "cannot reach server at ..."** → start the backend first or pass `--url http://host:port`.
- **No LLM configured / provider unreachable** → check `GET /api/health` (or `python -m cli health`). The engine falls back to deterministic planning; set `WH_LLM_*` variables and restart the server for full LLM autonomy. For Ollama, ensure `ollama serve` is running and the model is pulled (`ollama pull llama3.1`).
- **Want a fresh platform database** → stop the backend and delete `server_data/wolfhunter.db` (it is recreated on next start).
- **Next.js build/type errors** → run `npm.cmd run build` inside `web/` and fix reported TypeScript errors; ensure Node.js is 20.9+.
- **Task is rejected with 403** → `authorized` must be `true` (UI checkbox / CLI `--authorized` / API `authorized: true`).
- **Scanner CLI issues** — `Permission denied when running` → run `chmod +x wolf_hunter.py` or use `python3 wolf_hunter.py`; `Target not reachable` → verify the URL/IP, scheme (`http`/`https`), and network connectivity.

## Contributing

Contributions, bug reports, and feature ideas are welcome!

1. Fork the repo and create a feature branch: `git checkout -b feature/my-feature`
2. Commit your changes: `git commit -m "Add my feature"`
3. Push and open a Pull Request.

Please keep new modules aligned with the safety/scope model and add tests where possible (`pytest tests -q`).

## License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

<div align="center">

*Made for learning. Hunt responsibly. 🐺*

</div>
