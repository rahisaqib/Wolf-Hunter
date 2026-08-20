# 🐺 Wolf Hunter

**Full Web Application Security Testing Framework**

*Automated reconnaissance, scanning, and vulnerability chaining for authorized penetration testing.*

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-purple)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Educational-yellow)


## ⚠️ Legal Disclaimer — Read This First

> **Wolf Hunter is provided for EDUCATIONAL and AUTHORIZED SECURITY TESTING PURPOSES ONLY.**

**USE THIS TOOL AT YOUR OWN RISK.** By downloading, installing, or running Wolf Hunter, you agree that:

1. You will **only** use it against systems you **own** or for which you have **explicit, written authorization** to test.
2. You are solely responsible for your actions and for complying with all applicable **local, state, national, and international laws**.
3. Unauthorized scanning, access, or exploitation of computer systems is **illegal** and may result in criminal and civil penalties.
4. This project is intended for **study, research, and lab practice** (e.g. your own VMs, intentionally vulnerable apps like DVWA, `testphp.vulnweb.com`, `scanme.nmap.org`).
5. The authors and contributors provide this software **"AS IS", without warranty of any kind**, and assume **no liability** for any misuse, damage, or legal consequences arising from its use.

**If you do not agree with these terms, do not use this tool.**

## 📖 Table of Contents

- [Features](#-features)
- [Requirements](#-requirements)
- [Download / Clone](#-download--clone)
- [Permissions](#-permissions)
- [Setup / Installation](#-setup--installation)
- [Usage / Getting Started](#-usage--getting-started)
- [Command-Line Options](#-command-line-options)
- [Output & Reports](#-output--reports)
- [Project Structure](#-project-structure)
- [Safety & Scope Controls](#-safety--scope-controls)
- [Troubleshooting](#-troubleshooting)
- [Contributing](#-contributing)
- [License](#-license)


## ✨ Features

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

---

## 📦 Requirements

- **OS:** Kali Linux (recommended) or another Debian-based Linux. Most bundled tools ship with Kali.
- **Python:** 3.8 or newer + `pip3`.
- **Privileges:** `sudo`/root recommended (some scans and installs require it).
- **Python packages** (auto-installed by `setup.sh` or `requirements.txt`):
  `rich`, `pyfiglet`, `requests`, `beautifulsoup4`, `python-nmap`, `jinja2`, `lxml`
- **External security tools** (optional but recommended — Wolf Hunter skips tests whose tools are missing):
  `nmap`, `nikto`, `gobuster`, `sqlmap`, `hydra`, `nuclei`, `ffuf`, `sslscan`, `whatweb`, `wpscan`, and more.

---

## 📥 Download / Clone

Clone the repository from GitHub with **git**:

```bash
git clone https://github.com/rahisaqib/wolf-hunter.git

# Move into the project directory
cd wolf-hunter
```

Don't have git? Install it first:

```bash
sudo apt update && sudo apt install -y git
```

Alternatively, download the ZIP from the GitHub page (**Code → Download ZIP**) and extract it:

```bash
unzip wolf-hunter-main.zip
cd wolf-hunter-main
```

---

## 🔑 Permissions

Make the installer and the main script executable:

```bash
chmod +x setup.sh
chmod +x wolf_hunter.py
```

`chmod +x` grants the *execute* permission so you can run the files directly (e.g. `./wolf_hunter.py`).
You can also run them without this via `bash setup.sh` or `python3 wolf_hunter.py`.

---

## 🛠 Setup / Installation

The included `setup.sh` installs Python dependencies **and** attempts to auto-install missing security tools (via `apt` → `pip`/`pipx` → `go` → `git`).

```bash
# Recommended: run as root so apt/tool installs work
sudo bash setup.sh
```

What the installer does:
- Installs the required Python packages.
- Checks for ~40 security tools and tries to install any that are missing.
- Optionally installs Playwright + Chromium for the headless deep crawler.
- Makes `wolf_hunter.py` executable and creates a `wolfhunter` symlink (when run as root).

**Manual Python-only install** (if you just want the Python deps):

```bash
pip3 install --break-system-packages -r requirements.txt
```

**Verify your tool availability** at any time:

```bash
python3 wolf_hunter.py --check-deps
```

---

## 🚀 Usage / Getting Started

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

---

## ⚙️ Command-Line Options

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

---

## 📊 Output & Reports

- Results are written to `wolf_hunter_reports/<target>_<timestamp>/` by default (or your `-o` directory).
- A **terminal report** is always shown; add `--html-report` for an HTML file.
- Report/result folders are **git-ignored** so your scan data stays local and isn't accidentally committed.

---

## 🗂 Project Structure

```
wolf-hunter/
├── wolf_hunter.py      # Main entry point (CLI + orchestrator)
├── config.py           # Global config, tool paths, OWASP mapping
├── banner.py           # Banner, disclaimer, UI helpers
├── setup.sh            # Installer for Python deps + security tools
├── requirements.txt    # Python dependencies
├── core/               # Orchestration, scope guard, chain engine, reasoning
├── modules/            # ~30 testing modules (recon, sqli, xss, jwt, ...)
├── reporting/          # Terminal / HTML / chain reporters
├── wordlists/          # Bundled wordlists
└── tests/              # Unit tests
```

---

## 🛡 Safety & Scope Controls

Wolf Hunter is built to keep testing **inside authorized boundaries**:

- **Authorization gate** — you must pass `--authorized` (or confirm interactively) before any traffic is sent.
- **Scope guard** — `--in-scope` / `--out-of-scope` allow/deny lists (denylist always wins).
- **Safety profiles** — `safe` (non-destructive), `normal` (balanced), `aggressive` (fast).
- **Rate limiting** — throttle requests per second with `--rate-limit`.

Please keep these controls enabled and never widen scope beyond what you're authorized to test.

---

## 🧰 Troubleshooting

- **`pip install` fails with "externally managed environment"** → use `pip3 install --break-system-packages -r requirements.txt` or a virtualenv.
- **Many tools show as missing** → run `sudo bash setup.sh`, or install them via `apt` on Kali. Missing tools are simply skipped.
- **Permission denied when running** → run `chmod +x wolf_hunter.py` or use `python3 wolf_hunter.py`.
- **Target not reachable** → verify the URL/IP, scheme (`http`/`https`), and your network connectivity.

---

## 🤝 Contributing

Contributions, bug reports, and feature ideas are welcome!

1. Fork the repo and create a feature branch: `git checkout -b feature/my-feature`
2. Commit your changes: `git commit -m "Add my feature"`
3. Push and open a Pull Request.

Please keep new modules aligned with the safety/scope model and add tests where possible.

---

## 📜 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

<div align="center">

*Made for learning. Hunt responsibly. 🐺*
