#!/usr/bin/env python3
"""Wolf Hunter — one-command setup and launcher.

    python start.py            # installs what is missing, starts backend + UI
    python start.py --dev      # UI in Next.js development mode
    python start.py --no-ui    # backend only
    python start.py --setup-only --no-llm-setup   # prepare without starting

First run creates .venv, installs Python dependencies, installs/builds the web UI,
optionally configures an LLM in .env, then starts:
    backend  http://127.0.0.1:8787  (FastAPI + SQLite)
    web UI   http://localhost:3000  (Next.js)
"""

import argparse
import hashlib
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path

try:  # keep child logs and our own output safe on Windows code pages
    sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
    sys.stderr.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
except Exception:
    pass

ROOT = Path(__file__).resolve().parent
VENV = ROOT / ".venv"
PY = VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
REQUIREMENTS = ROOT / "requirements-server.txt"
REQ_STAMP = VENV / ".requirements.sha256"
WEB = ROOT / "web"
ENV_FILE = ROOT / ".env"

MIN_PYTHON = (3, 10)
MIN_NODE = (20, 9)


# ── pretty output ──────────────────────────────────────────────────
def step(message):
    print(f"\n==> {message}")


def info(message):
    print(f"    {message}")


def fail(message):
    print(f"\n[!] {message}")
    sys.exit(1)


def banner():
    print("\nWolf Hunter - autonomous pentest platform")
    print("------------------------------------------")


# ── small helpers ──────────────────────────────────────────────────
def run_command(cmd, cwd=None, env=None, capture=False, check=True):
    result = subprocess.run(
        cmd, cwd=str(cwd) if cwd else None, env=env,
        capture_output=capture, text=True)
    if check and result.returncode != 0:
        if capture and (result.stdout or result.stderr):
            print(result.stdout or "")
            print(result.stderr or "")
        fail(f"command failed ({result.returncode}): {' '.join(map(str, cmd))}")
    return result


def npm_command():
    if os.name == "nt":
        return shutil.which("npm.cmd") or shutil.which("npm")
    return shutil.which("npm")


def read_env_file():
    values = {}
    if not ENV_FILE.exists():
        return values
    for line in ENV_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
            value = value[1:-1]
        values[key.strip()] = value
    return values


def update_env_file(values):
    lines = ENV_FILE.read_text(encoding="utf-8").splitlines() if ENV_FILE.exists() else []
    pending = dict(values)
    out = []
    for line in lines:
        stripped = line.strip()
        if "=" in stripped and not stripped.startswith("#"):
            key = stripped.split("=", 1)[0].strip()
            if key in pending:
                out.append(f"{key}={pending.pop(key)}")
                continue
        out.append(line)
    for key, value in pending.items():
        out.append(f"{key}={value}")
    ENV_FILE.write_text("\n".join(out).strip() + "\n", encoding="utf-8")


def port_free(host, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(0.3)
        if probe.connect_ex((host, port)) == 0:
            return False
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((host, port))
            return True
        except OSError:
            return False


# ── setup steps ────────────────────────────────────────────────────
def check_python():
    if sys.version_info < MIN_PYTHON:
        fail(f"Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]}+ is required "
             f"(found {sys.version.split()[0]}).")
    info(f"Python {sys.version.split()[0]}")


def ensure_venv():
    if not PY.exists():
        step("Creating the Python virtual environment (.venv)")
        run_command([sys.executable, "-m", "venv", str(VENV)])
    if not PY.exists():
        fail("could not create .venv (try: python -m venv .venv)")


def requirements_hash():
    return hashlib.sha256(REQUIREMENTS.read_bytes()).hexdigest()


def ensure_python_deps(reinstall=False):
    wanted = requirements_hash()
    current = REQ_STAMP.read_text(encoding="utf-8").strip() if REQ_STAMP.exists() else ""
    if current == wanted and not reinstall:
        info("Python dependencies are installed")
        return
    step("Installing Python dependencies (first run can take a minute)")
    run_command([str(PY), "-m", "pip", "install", "--disable-pip-version-check",
                 "-r", str(REQUIREMENTS)])
    REQ_STAMP.write_text(wanted, encoding="utf-8")


def ensure_node():
    node = shutil.which("node")
    if not node:
        fail("Node.js is required for the web UI. Install Node 20.9+ from "
             "https://nodejs.org and run this launcher again.")
    result = run_command([node, "--version"], capture=True)
    version = (result.stdout or "").strip().lstrip("v")
    try:
        parts = tuple(int(x) for x in version.split(".")[:2])
    except ValueError:
        parts = (0, 0)
    if parts < MIN_NODE:
        fail(f"Node.js {MIN_NODE[0]}.{MIN_NODE[1]}+ is required "
             f"(found {version or 'unknown'}).")
    info(f"Node.js {version}")
    if not npm_command():
        fail("npm was not found. Reinstall Node.js (which includes npm).")


def ensure_web(reinstall=False, rebuild=False):
    npm = npm_command()
    if not (WEB / "node_modules").exists() or reinstall:
        step("Installing web UI dependencies")
        run_command([npm, "install", "--no-fund", "--no-audit"], cwd=WEB)
    else:
        info("Web UI dependencies are installed")
    if rebuild or not (WEB / ".next" / "BUILD_ID").exists():
        step("Building the web UI (first run can take a minute)")
        run_command([npm, "run", "build"], cwd=WEB)
    else:
        info("Web UI is built")


def configure_llm(disabled=False):
    if disabled or not sys.stdin or not sys.stdin.isatty():
        return
    env = {**read_env_file(), **os.environ}
    configured = any(env.get(key) for key in
                     ("WH_LLM_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"))
    if configured or str(env.get("WH_LLM_PROVIDER", "")).lower() == "ollama":
        provider = env.get("WH_LLM_PROVIDER") or "auto"
        info(f"LLM configured (provider: {provider})")
        return

    print("\nNo LLM is configured. Without one the engine only runs deterministic "
          "fallback planning.")
    print("  1) Anthropic (Claude)")
    print("  2) OpenAI or an OpenAI-compatible gateway")
    print("  3) Local Ollama")
    print("  4) Skip for now")
    choice = input("Choose [1-4, default 4]: ").strip() or "4"
    if choice == "4":
        info("Skipping LLM setup. Add WH_LLM_* values to .env later to enable it.")
        return

    values = {}
    if choice == "1":
        values["WH_LLM_PROVIDER"] = "anthropic"
        values["WH_LLM_MODEL"] = input("Model [claude-sonnet-4-20250514]: ").strip() or "claude-sonnet-4-20250514"
        values["WH_LLM_API_KEY"] = input("Anthropic API key: ").strip()
    elif choice == "2":
        values["WH_LLM_PROVIDER"] = "openai"
        values["WH_LLM_BASE_URL"] = input("Base URL [https://api.openai.com/v1]: ").strip() or "https://api.openai.com/v1"
        values["WH_LLM_MODEL"] = input("Model [gpt-4o-mini]: ").strip() or "gpt-4o-mini"
        values["WH_LLM_API_KEY"] = input("API key: ").strip()
    elif choice == "3":
        values["WH_LLM_PROVIDER"] = "ollama"
        values["WH_LLM_BASE_URL"] = input("Base URL [http://127.0.0.1:11434/v1]: ").strip() or "http://127.0.0.1:11434/v1"
        values["WH_LLM_MODEL"] = input("Model [llama3.1]: ").strip() or "llama3.1"
    else:
        info("No LLM configured.")
        return

    if values:
        update_env_file(values)
        os.environ.update(values)
        info("Saved LLM settings to .env")


# ── process management ─────────────────────────────────────────────
def stream_output(prefix, process):
    def pump():
        for line in iter(process.stdout.readline, ""):
            if line:
                print(f"[{prefix}] {line.rstrip()}", flush=True)

    threading.Thread(target=pump, daemon=True).start()


def start_process(name, cmd, cwd=None, env=None):
    process = subprocess.Popen(
        cmd, cwd=str(cwd) if cwd else None, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, bufsize=1, encoding="utf-8", errors="replace",
    )
    stream_output(name, process)
    return process


def stop_process(process):
    if process is None or process.poll() is not None:
        return
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)],
                           capture_output=True)
        else:
            process.terminate()
        process.wait(timeout=10)
    except Exception:
        try:
            process.kill()
        except Exception:
            pass


def wait_for_http(url, timeout, process, label):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if process.poll() is not None:
            fail(f"{label} exited during startup (see its log above).")
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                if response.status < 500:
                    return
        except (urllib.error.URLError, ConnectionError, TimeoutError, OSError):
            pass
        time.sleep(0.4)
    fail(f"{label} did not become reachable at {url}")


def main():
    parser = argparse.ArgumentParser(
        description="Wolf Hunter one-command setup and launcher.")
    parser.add_argument("--port", type=int, default=8787, help="backend port (default 8787)")
    parser.add_argument("--web-port", type=int, default=3000, help="web UI port (default 3000)")
    parser.add_argument("--host", default="127.0.0.1", help="backend bind host")
    parser.add_argument("--db", help="SQLite database path")
    parser.add_argument("--dev", action="store_true", help="run the UI in Next.js dev mode")
    parser.add_argument("--no-ui", action="store_true", help="start the backend only")
    parser.add_argument("--no-browser", action="store_true", help="do not open a browser")
    parser.add_argument("--no-llm-setup", action="store_true", help="skip the LLM prompt")
    parser.add_argument("--reinstall", action="store_true", help="reinstall Python and web dependencies")
    parser.add_argument("--rebuild", action="store_true", help="rebuild the web UI")
    parser.add_argument("--setup-only", action="store_true", help="install/prepare without starting")
    args = parser.parse_args()

    banner()
    check_python()
    ensure_venv()
    ensure_python_deps(reinstall=args.reinstall)
    configure_llm(disabled=args.no_llm_setup)

    if not args.no_ui:
        ensure_node()
        ensure_web(reinstall=args.reinstall, rebuild=args.rebuild)

    if args.setup_only:
        print("\nSetup complete.")
        print(f"Start it with: {Path(sys.executable).name} start.py")
        return 0

    if not port_free(args.host, args.port):
        fail(f"port {args.port} is already in use "
             f"(use --port to choose another one).")
    web_port_free = port_free("127.0.0.1", args.web_port)

    backend_cmd = [str(PY), "-m", "server", "--host", args.host,
                   "--port", str(args.port)]
    if args.db:
        backend_cmd += ["--db", args.db]

    step("Starting the backend")
    backend = start_process("api", backend_cmd, cwd=ROOT, env=os.environ.copy())
    wait_for_http(f"http://{args.host}:{args.port}/api/health", 60, backend, "backend")

    ui_process = None
    ui_url = None
    if not args.no_ui:
        if not web_port_free:
            stop_process(backend)
            fail(f"web UI port {args.web_port} is already in use "
                 f"(use --web-port to choose another one).")
        npm = npm_command()
        env = os.environ.copy()
        env["WH_API_URL"] = f"http://{args.host}:{args.port}"
        if args.dev:
            ui_cmd = [npm, "run", "dev", "--", "-p", str(args.web_port)]
        else:
            ui_cmd = [npm, "run", "start", "--", "-p", str(args.web_port)]
        step("Starting the web UI")
        ui_process = start_process("web", ui_cmd, cwd=WEB, env=env)
        wait_for_http(f"http://127.0.0.1:{args.web_port}/", 120, ui_process, "web UI")
        ui_url = f"http://localhost:{args.web_port}"

    env_file = read_env_file()
    provider = env_file.get("WH_LLM_PROVIDER") or os.environ.get("WH_LLM_PROVIDER") or "auto"
    llm_line = f"{provider}" if any(env_file.get(k) for k in
                                    ("WH_LLM_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY")) \
        or provider == "ollama" else "not configured (deterministic fallback)"

    print("\n" + "-" * 60)
    print("Wolf Hunter is running")
    if ui_url:
        print(f"  Web UI:  {ui_url}")
    print(f"  API:     http://{args.host}:{args.port}/api/health")
    print(f"  CLI:     {PY} -m cli")
    print(f"  LLM:     {llm_line}")
    print("  Stop:    press Ctrl+C")
    print("-" * 60)

    if ui_url and not args.no_browser:
        try:
            webbrowser.open(ui_url)
        except Exception:
            pass

    try:
        while True:
            time.sleep(0.5)
            if backend.poll() is not None:
                fail("backend stopped unexpectedly.")
            if ui_process is not None and ui_process.poll() is not None:
                fail("web UI stopped unexpectedly.")
    except KeyboardInterrupt:
        print("\nStopping Wolf Hunter...")
    finally:
        stop_process(ui_process)
        stop_process(backend)
    return 0


if __name__ == "__main__":
    sys.exit(main())
