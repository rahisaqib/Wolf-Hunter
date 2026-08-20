#!/usr/bin/env python3
"""
Wolf Hunter - Vulnerability Chain Analyzer
Detects attack chains by correlating multiple findings.
"""

import uuid
from rich.console import Console
from rich.table import Table

console = Console()


# Pre-defined chain patterns: (chain_name, required_keywords_sets, severity, narrative_template)
CHAIN_PATTERNS = [
    {
        "name": "Info Disclosure → SSRF → Remote Code Execution",
        "steps": [
            ["information disclosure", "internal", "debug", "verbose error", "stack trace"],
            ["ssrf", "server-side request", "internal network"],
            ["rce", "remote code", "command injection", "code execution"],
        ],
        "severity": "critical",
        "narrative": "An attacker discovers internal infrastructure details through {0}, then leverages {1} to access internal services, ultimately achieving {2}.",
    },
    {
        "name": "Open Redirect → XSS → Session Hijacking",
        "steps": [
            ["open redirect", "redirect", "url redirect"],
            ["xss", "cross-site scripting", "reflected", "script injection"],
            ["session", "cookie", "token", "authentication"],
        ],
        "severity": "high",
        "narrative": "An attacker exploits {0} to deliver a malicious URL, chains it with {1} to execute scripts in the victim's browser, stealing session data via {2}.",
    },
    {
        "name": "SQL Injection → Data Exfiltration → Privilege Escalation",
        "steps": [
            ["sql injection", "sqli", "database", "union select"],
            ["data", "credentials", "password", "hash", "dump"],
            ["admin", "privilege", "escalation", "root", "elevated"],
        ],
        "severity": "critical",
        "narrative": "An attacker exploits {0} to extract sensitive data including {1}, using leaked credentials to achieve {2}.",
    },
    {
        "name": "Default Credentials → Admin Access → File Upload → RCE",
        "steps": [
            ["default credential", "default password", "weak password", "brute force"],
            ["admin", "dashboard", "control panel", "management"],
            ["file upload", "upload", "shell", "webshell"],
        ],
        "severity": "critical",
        "narrative": "Using {0} the attacker gains {1}, then uploads a malicious file via {2} to achieve remote code execution.",
    },
    {
        "name": "Directory Traversal → Source Code Disclosure → Credential Leak",
        "steps": [
            ["directory traversal", "path traversal", "lfi", "local file"],
            ["source code", "config", ".env", "configuration", "backup"],
            ["credential", "password", "api key", "secret", "token"],
        ],
        "severity": "critical",
        "narrative": "An attacker exploits {0} to access {1}, revealing {2} that grant further unauthorized access.",
    },
    {
        "name": "Broken Authentication → IDOR → Data Breach",
        "steps": [
            ["authentication", "login bypass", "session", "auth failure"],
            ["idor", "insecure direct object", "access control", "authorization"],
            ["data", "personal", "sensitive", "pii", "user data"],
        ],
        "severity": "high",
        "narrative": "Exploiting {0}, an attacker bypasses access controls via {1}, leading to {2}.",
    },
    {
        "name": "CORS Misconfiguration → XSS → Account Takeover",
        "steps": [
            ["cors", "cross-origin", "access-control-allow-origin"],
            ["xss", "cross-site scripting", "script injection"],
            ["account", "session", "takeover", "csrf"],
        ],
        "severity": "high",
        "narrative": "A permissive {0} combined with {1} enables {2}.",
    },
    {
        "name": "Exposed Service → Weak Configuration → Exploitation",
        "steps": [
            ["open port", "exposed service", "unnecessary port", "database exposed"],
            ["misconfiguration", "default config", "weak", "unpatched"],
            ["exploit", "vulnerability", "cve", "known vulnerability"],
        ],
        "severity": "high",
        "narrative": "An {0} with {1} is vulnerable to {2}.",
    },
    {
        "name": "Subdomain Takeover → Phishing → Credential Theft",
        "steps": [
            ["subdomain", "dns", "cname", "takeover"],
            ["phishing", "spoof", "impersonat"],
            ["credential", "password", "login"],
        ],
        "severity": "high",
        "narrative": "{0} enables {1}, which can be used for {2}.",
    },
    {
        "name": "Security Misconfiguration → Information Disclosure → Targeted Attack",
        "steps": [
            ["misconfiguration", "missing header", "security header", "default"],
            ["information disclosure", "version", "technology", "fingerprint"],
            ["exploit", "vulnerability", "cve", "attack"],
        ],
        "severity": "medium",
        "narrative": "{0} reveals {1}, enabling {2}.",
    },
]


class VulnChainAnalyzer:
    """Analyze findings to detect vulnerability chains."""

    def __init__(self):
        self.chains = []

    def analyze_chains(self, findings):
        """Detect vulnerability chains from the findings list."""
        console.print("  [cyan]Analyzing vulnerability chains...[/]")

        for pattern in CHAIN_PATTERNS:
            chain = self._match_pattern(pattern, findings)
            if chain:
                self.chains.append(chain)

        if self.chains:
            console.print(f"  [bold red]⚡ Detected {len(self.chains)} vulnerability chain(s)![/]")
            self._display_chains()
        else:
            console.print("  [dim]No vulnerability chains detected.[/]")

        return self.chains

    def _match_pattern(self, pattern, findings):
        """Try to match a chain pattern against findings."""
        matched_steps = []

        for step_keywords in pattern["steps"]:
            step_finding = self._find_matching_finding(step_keywords, findings)
            if step_finding:
                matched_steps.append(step_finding)

        # Need at least 2 steps to form a chain
        if len(matched_steps) >= 2:
            # Generate narrative
            step_titles = [s.get("title", "vulnerability") for s in matched_steps]
            try:
                narrative = pattern["narrative"].format(*step_titles)
            except (IndexError, KeyError):
                narrative = f"Chain: {' → '.join(step_titles)}"

            chain = {
                "chain_id": str(uuid.uuid4())[:8],
                "title": pattern["name"],
                "steps": matched_steps,
                "combined_severity": self._escalate_severity(pattern["severity"]),
                "combined_cvss": self._calculate_chain_cvss(matched_steps),
                "attack_narrative": narrative,
                "impact": f"Multi-stage attack combining {len(matched_steps)} vulnerabilities for escalated impact.",
            }
            return chain

        return None

    def _find_matching_finding(self, keywords, findings):
        """Find a finding that matches any of the keywords."""
        for finding in findings:
            text = (
                finding.get("title", "") + " " +
                finding.get("description", "") + " " +
                finding.get("owasp_category", "")
            ).lower()
            for kw in keywords:
                if kw.lower() in text:
                    return finding
        return None

    def _escalate_severity(self, base_severity):
        """Chains escalate severity by one level."""
        escalation = {
            "medium": "high",
            "high": "critical",
            "critical": "critical",
            "low": "medium",
            "info": "low",
        }
        return escalation.get(base_severity, base_severity)

    def _calculate_chain_cvss(self, steps):
        """Calculate combined CVSS for a chain."""
        scores = [s.get("cvss_score", 0) for s in steps if s.get("cvss_score")]
        if scores:
            # Chain CVSS = max individual + bonus
            return min(10.0, max(scores) + len(scores) * 0.5)
        return 7.5  # Default chain score

    def _display_chains(self):
        """Display detected chains in a Rich table."""
        table = Table(title="⚡ Vulnerability Chains Detected", show_lines=True, border_style="red")
        table.add_column("Chain", style="bold red", min_width=40)
        table.add_column("Steps", justify="center")
        table.add_column("Severity", justify="center")
        table.add_column("CVSS", justify="center")

        for chain in self.chains:
            sev = chain["combined_severity"]
            color = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "blue"}.get(sev, "white")
            table.add_row(
                chain["title"],
                str(len(chain["steps"])),
                f"[{color}]{sev.upper()}[/]",
                f"{chain['combined_cvss']:.1f}",
            )
        console.print(table)
