#!/usr/bin/env python3
"""
Wolf Hunter - Configuration Module
Global configuration, tool paths, timeouts, and constants.
"""

import shutil
import os
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

# ──────────────────────────────────────────────
# All tools used by Wolf Hunter
# ──────────────────────────────────────────────
ALL_TOOLS = [
    # Reconnaissance
    "nmap", "masscan", "whois", "dig", "host", "dnsrecon",
    "theHarvester", "subfinder", "amass", "wafw00f", "whatweb",
    # Enumeration
    "dirb", "gobuster", "ffuf", "feroxbuster", "wfuzz", "katana",
    # Vulnerability Scanning
    "nikto", "nuclei", "wpscan", "joomscan", "droopescan", "cmseek",
    # Injection
    "sqlmap", "commix", "dalfox",
    # SSL/TLS
    "sslscan", "sslyze", "testssl", "testssl.sh",
    # Brute Force
    "hydra", "medusa", "ncrack",
    # Exploitation
    "msfconsole", "searchsploit",
    # Web & API
    "arjun", "curl", "httpx", "wget",
    # Password Cracking
    "john", "hashcat",
    # Network Services
    "enum4linux", "snmpwalk", "smbclient", "nbtscan", "onesixtyone",
    # Misc
    "xsltproc", "xmllint", "jq", "nc",
]


# ──────────────────────────────────────────────
# OWASP Top 10 - 2021 Categories
# ──────────────────────────────────────────────
OWASP_TOP_10 = {
    "A01": {"name": "Broken Access Control", "desc": "Failures in enforcing access restrictions, allowing unauthorized access to data or functionality."},
    "A02": {"name": "Cryptographic Failures", "desc": "Weaknesses related to cryptography (or lack thereof) leading to exposure of sensitive data."},
    "A03": {"name": "Injection", "desc": "SQL, NoSQL, OS command, LDAP injection flaws where untrusted data is sent to an interpreter."},
    "A04": {"name": "Insecure Design", "desc": "Missing or ineffective security controls in the application's design and architecture."},
    "A05": {"name": "Security Misconfiguration", "desc": "Insecure default configurations, incomplete setups, open cloud storage, verbose error messages."},
    "A06": {"name": "Vulnerable & Outdated Components", "desc": "Use of components with known vulnerabilities or unsupported/outdated software."},
    "A07": {"name": "Identification & Authentication Failures", "desc": "Weaknesses in authentication mechanisms allowing credential stuffing, brute force, or session hijacking."},
    "A08": {"name": "Software & Data Integrity Failures", "desc": "Failures to verify integrity of software updates, CI/CD pipelines, or data deserialization."},
    "A09": {"name": "Security Logging & Monitoring Failures", "desc": "Insufficient logging, monitoring, and alerting enabling attacks to go undetected."},
    "A10": {"name": "Server-Side Request Forgery (SSRF)", "desc": "Application fetches remote resources without validating user-supplied URLs."},
}

SEVERITY_COLORS = {
    "critical": "bold red",
    "high":     "red",
    "medium":   "yellow",
    "low":      "blue",
    "info":     "dim white",
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# ──────────────────────────────────────────────
# Default wordlist paths (Kali Linux)
# ──────────────────────────────────────────────
DEFAULT_WORDLISTS = {
    "dirs":      "/usr/share/wordlists/dirb/common.txt",
    "dirs_med":  "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
    "users":     "/usr/share/wordlists/metasploit/unix_users.txt",
    "passwords": "/usr/share/wordlists/rockyou.txt",
}


def _detect_tool_paths():
    """Auto-detect installed tool paths."""
    paths = {}
    for tool in ALL_TOOLS:
        path = shutil.which(tool)
        paths[tool] = path if path else None
    return paths


def get_config():
    """Return a mutable configuration dictionary."""
    tool_paths = _detect_tool_paths()

    # Determine which local wordlists exist
    wordlists = {}
    script_dir = os.path.dirname(os.path.abspath(__file__))
    for key, default_path in DEFAULT_WORDLISTS.items():
        local_path = os.path.join(script_dir, "wordlists", f"common_{key}.txt")
        if os.path.exists(default_path):
            wordlists[key] = default_path
        elif os.path.exists(local_path):
            wordlists[key] = local_path
        else:
            wordlists[key] = None

    return {
        "tools": tool_paths,
        "timeouts": {
            "quick":    120,
            "standard": 300,
            "deep":     900,
        },
        "severity_colors": SEVERITY_COLORS,
        "severity_order":  SEVERITY_ORDER,
        "owasp":           OWASP_TOP_10,
        "wordlists":       wordlists,
        "scan_mode":       "standard",
        "allow_brute_force":  False,
        "allow_exploitation": False,
        "html_report":        False,
        "target":          "",
        "target_info":     {},
        "output_dir":      "",
        "auth":            {},
        "auth_sessions":   {},
        "allow_oast":      True,
        "oast_host":       None,
        "oast_port":       9999,
        "scope":           {"allowlist": [], "denylist": []},
        "safety_profile":  "normal",
        "rate_limit_rps":  10.0,
        "require_authorization": True,
        "authorized":      False,
    }


def check_tools(config):
    """Display tool availability table using Rich."""
    table = Table(title="🔧  Tool Availability Check", show_lines=False, border_style="dim")
    table.add_column("Tool", style="cyan", min_width=18)
    table.add_column("Status", justify="center", min_width=12)
    table.add_column("Path", style="dim")

    available = 0
    missing = 0
    for tool in ALL_TOOLS:
        path = config["tools"].get(tool)
        if path:
            table.add_row(tool, "[bold green]✓ Available[/]", path)
            available += 1
        else:
            table.add_row(tool, "[bold red]✗ Missing[/]", "—")
            missing += 1

    console.print(table)
    console.print(f"\n  [green]Available:[/] {available}  |  [red]Missing:[/] {missing}  |  Total: {len(ALL_TOOLS)}\n")

    if missing > 0:
        console.print("[yellow]  ⚠  Some tools are missing. Wolf Hunter will skip tests requiring unavailable tools.[/]\n")

    return available, missing
