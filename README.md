# 🐺 Wolf Hunter

**Autonomous penetration-testing platform — planner/worker agent loop, web UI and CLI.**

> ⚠️ **Authorized testing only.** Use Wolf Hunter only against systems you own or have
> explicit written permission to test. Unauthorized scanning, access or exploitation is
> illegal. The software is provided "AS IS" without warranty; you are responsible for
> your actions and for complying with all applicable laws. See [LICENSE](LICENSE).
> If you do not agree, do not use this tool.

## Quick start

**Windows** — double-click `start.bat`, or in PowerShell:

```powershell
.\start.bat
```

**Linux / macOS:**

```bash
./start.sh
```

That is the whole setup. The launcher automatically:

1. Creates `.venv` and installs Python dependencies.
2. Installs the web UI dependencies and builds it (first run takes a minute).
3. Optionally asks for LLM settings and saves them to `.env`.
4. Starts the backend (`http://127.0.0.1:8787`) and the web UI (`http://localhost:3000`).
5. Opens the UI in your browser. Press **Ctrl+C** in the terminal to stop everything.

Requirements: **Python 3.10+** and **Node.js 20.9+** installed. No manual commands needed.

If you prefer to drive it yourself: `python start.py` (add `--dev` for a hot-reloading UI,
`--no-ui` for backend only, `--setup-only` to prepare without starting,
`--port`/`--web-port` to change ports).

### Skip the LLM prompt

The platform works without an LLM (deterministic fallback: login/recon loop), but full
autonomous planning needs one. Either answer the first-run prompt, or put this in `.env`:

```dotenv
WH_LLM_PROVIDER=anthropic
WH_LLM_MODEL=claude-sonnet-4-20250514
WH_LLM_API_KEY=sk-ant-...
```

OpenAI-compatible: `WH_LLM_PROVIDER=openai`, `WH_LLM_BASE_URL=https://api.openai.com/v1`.
Local Ollama: `WH_LLM_PROVIDER=ollama`, `WH_LLM_BASE_URL=http://127.0.0.1:11434/v1`.

## First task

In the web UI (`http://localhost:3000`):

1. Click **New task**.
2. Enter a **Goal** (e.g. "Assess this app for authentication issues") and the **Target URL**.
3. Tick **I confirm I am authorized to test this target**.
4. Click **Start task** and watch the overview, findings, graph, traffic and live activity.

Or from the terminal:

```powershell
.venv\Scripts\python.exe -m cli create --goal "Assess the lab app" --target http://127.0.0.1:8080 --authorized
.venv\Scripts\python.exe -m cli watch TASK_ID
```

Linux/macOS: `.venv/bin/python`.

### Grey-box (authenticated) testing

Add `--auth-type form` with the login URL and credentials; the session is reused by every
worker request (hidden CSRF fields are handled automatically):

```powershell
.venv\Scripts\python.exe -m cli create --goal "Grey-box admin check" --target https://target.example --authorized --workers 1 --auth-type form --login-url https://target.example/admin/login --username admin --password "<password>"
```

The UI has the same fields under **Grey-box authentication** (form / bearer / cookie).
Credentials are stored locally in `server_data/wolfhunter.db`, redacted in API responses,
and the recorded login traffic hides the password.

## What it does

- **Main-agent loop:** an LLM planner dispatches intents → concurrent workers run tools →
  results (summary, facts, findings, hints) come back to the planner → it re-plans until
  the goal is proven.
- **Dual graph:** shared asset graph (domain → subdomain → service → app → endpoint) plus
  a per-task exploration graph (goal/intent/fact/finding/hint with lineage and anchors).
- **Evidence:** every worker HTTP request is captured as traffic; findings can bind the
  exact exchange as proof.
- **Worker tools:** `http_fetch`, `run_shell`, `run_wolf_module` (existing scanner modules),
  `record_asset`, `record_fact`, `record_finding`, `finish_intent`.
- **Safety:** authorization gate, per-task allowlist/denylist, rate limiting, blocked shell
  patterns, budgets, pause/resume/cancel, untrusted tool-output framing.
- **Interfaces:** Next.js operator console and `python -m cli` (subcommands, `--json`,
  live `watch`, interactive `wolf>` REPL).

Original scanner CLI (`wolf_hunter.py`) is still included and works as before.

## CLI cheatsheet

| Command | Purpose |
| --- | --- |
| `python -m cli` | interactive shell |
| `python -m cli health` | server + LLM status |
| `python -m cli create --goal G --target T --authorized [--auth-type ...]` | create/start a task |
| `python -m cli tasks` / `show ID` / `watch ID` | list, detail, live activity |
| `python -m cli findings ID` / `graph ID` / `traffic ID [--detail ID]` / `assets` / `usage` | inspect results |
| `python -m cli start\|pause\|resume\|cancel ID` | task controls |

`--url http://host:port` chooses the server; `--json` prints raw JSON.

## Tests

```powershell
.venv\Scripts\python.exe -m pytest tests -q     # 28 passing
```

## Troubleshooting

- **`python` opens Microsoft Store / "Python was not found"** — use `start.bat` (it tries
  the `py` launcher first) or run `start.py` with your real Python path.
- **PowerShell blocks npm scripts** — the launcher calls `npm.cmd` directly; no policy change needed.
- **Port already in use** — `python start.py --port 8788 --web-port 3001`.
- **Frontend can't reach the API** — start it with the launcher (it sets `WH_API_URL`), or set
  `WH_API_URL=http://127.0.0.1:8787` manually before starting the UI.
- **Want a clean database** — stop the app and delete `server_data/wolfhunter.db`.
- **No LLM / provider unreachable** — check `python -m cli health`; add `WH_LLM_*` to `.env`
  and restart. Ollama must be running (`ollama serve`, `ollama pull llama3.1`).

## Advanced

- Full architecture, API reference, manual Linux/macOS/Windows setup, environment variables
  and design notes: **[docs/PLATFORM.md](docs/PLATFORM.md)**.
- Environment template: **[.env.example](.env.example)**.
- Manual backend only: `.venv\Scripts\python.exe -m server --port 8787`.
- Manual web UI: `cd web && npm install && npm run dev`.
- Original scanner: `python wolf_hunter.py -t http://target` (see `--help`); on Kali/Debian
  `sudo bash setup.sh` installs external tools.

---

<div align="center">

*Made for learning. Hunt responsibly. 🐺*

</div>
