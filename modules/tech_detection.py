#!/usr/bin/env python3
"""
Wolf Hunter - Technology Detection Module
CMS, framework, server, and WAF fingerprinting using whatweb, wpscan, joomscan, cmseek.
"""

import re
from datetime import datetime
from rich.console import Console
from rich.panel import Panel

console = Console()


class TechDetection:
    """Detect web technologies, CMS, frameworks, and versions."""

    def __init__(self, target, config, result_store, tool_executor):
        self.target = target
        self.config = config
        self.results = result_store
        self.executor = tool_executor
        self.findings = []
        self.target_info = config.get("target_info", {})
        self.url = self.target_info.get("url", target)

    def run(self):
        console.print(Panel("[bold cyan]🔬 Running Technology Detection[/]", border_style="cyan"))
        self._whatweb_scan()
        cms = self.target_info.get("cms")
        if cms and cms.lower() == "wordpress":
            self._run_wpscan()
        elif cms and cms.lower() == "joomla":
            self._run_joomscan()
        if self.executor.is_available("cmseek"):
            self._run_cmseek()
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ Tech detection complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="", tool="", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "TechDetection", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint, "timestamp": datetime.now().isoformat(),
        })

    def _whatweb_scan(self):
        if not self.executor.is_available("whatweb"):
            return
        mode = self.config.get("scan_mode", "standard")
        # Advanced whatweb: -a 4 (heavy/aggressive) in deep mode, -a 3 otherwise;
        # add -v verbose for richer plugin output. --color=never kept for parsing.
        aggression = "4" if mode == "deep" else "3"
        whatweb_args = [self.url, "-a", aggression, "-v", "--color=never"]
        whatweb_timeout = 200 if mode == "deep" else 120
        rc, stdout, _ = self.executor.run_tool("whatweb", whatweb_args, timeout=whatweb_timeout)
        if rc in (0, None) and stdout:
            self.results.add_data("whatweb", stdout)
            techs = self.target_info.get("technologies", [])
            # Parse whatweb output for technologies
            for item in re.findall(r'\[([^\]]+)\]', stdout):
                item = item.strip()
                if item and len(item) < 60 and item not in techs:
                    techs.append(item)
            self.target_info["technologies"] = techs
            self._add_finding(
                "Technology Stack Identified", "info",
                f"WhatWeb identified the following technologies on {self.url}",
                evidence=stdout[:1000], tool="whatweb", endpoint=self.url,
            )

    def _run_wpscan(self):
        if not self.executor.is_available("wpscan"):
            return
        console.print("  [cyan]WordPress detected — running WPScan...[/]")
        mode = self.config.get("scan_mode", "standard")
        # Advanced wpscan: expanded enumeration set — vulnerable plugins/themes (vp,vt),
        # timthumbs (tt), config backups (cb), db exports (dbe), users (u), media (m).
        # Deep mode also forces aggressive plugin & version detection.
        args = ["--url", self.url, "--enumerate", "vp,vt,tt,cb,dbe,u,m", "--no-banner", "--format", "cli"]
        if mode == "deep":
            args.extend(["--plugins-detection", "aggressive",
                         "--plugins-version-detection", "aggressive"])
        # Use API token if available
        api_token = os.environ.get("WPSCAN_API_TOKEN", "")
        if api_token:
            args.extend(["--api-token", api_token])

        rc, stdout, _ = self.executor.run_tool("wpscan", args, timeout=300)
        if rc in (0, None) and stdout:
            self.results.add_data("wpscan", stdout)
            # Parse for vulnerabilities
            vuln_count = stdout.lower().count("vulnerability")
            if vuln_count > 0:
                self._add_finding(
                    f"WordPress Vulnerabilities Found ({vuln_count})", "high",
                    f"WPScan detected {vuln_count} potential vulnerabilities in the WordPress installation.",
                    evidence=stdout[:2000],
                    remediation="Update WordPress core, themes, and plugins to latest versions.",
                    owasp="A06:2021 - Vulnerable & Outdated Components",
                    tool="wpscan", endpoint=self.url, cvss=7.0,
                )
            # Check for users
            users = re.findall(r'\|\s+(\w+)\s+\|', stdout)
            if users:
                self.results.add_data("wp_users", users)
                self._add_finding(
                    f"WordPress Users Enumerated ({len(users)})", "medium",
                    "WordPress user accounts were enumerated. These can be targeted for brute force.",
                    evidence=f"Users found: {', '.join(users[:10])}",
                    remediation="Disable user enumeration via security plugins.",
                    owasp="A07:2021 - Identification & Authentication Failures",
                    tool="wpscan", cvss=5.0,
                )

    def _run_joomscan(self):
        if not self.executor.is_available("joomscan"):
            return
        console.print("  [cyan]Joomla detected — running JoomScan...[/]")
        # Advanced joomscan: --enumerate-components enumerates installed components
        # (a common source of vulnerable extensions) on top of the core scan.
        rc, stdout, _ = self.executor.run_tool("joomscan", ["-u", self.url, "--enumerate-components"], timeout=400)
        if rc in (0, None) and stdout:
            self.results.add_data("joomscan", stdout)
            if "vulnerability" in stdout.lower() or "vuln" in stdout.lower():
                self._add_finding(
                    "Joomla Vulnerabilities Detected", "high",
                    "JoomScan found potential vulnerabilities in the Joomla installation.",
                    evidence=stdout[:2000],
                    remediation="Update Joomla and all extensions to the latest versions.",
                    owasp="A06:2021 - Vulnerable & Outdated Components",
                    tool="joomscan", endpoint=self.url, cvss=7.0,
                )

    def _run_cmseek(self):
        rc, stdout, _ = self.executor.run_tool("cmseek", ["-u", self.url, "--batch"], timeout=120)
        if rc in (0, None) and stdout:
            self.results.add_data("cmseek", stdout)
            cms_match = re.search(r"CMS:\s*(.+)", stdout)
            if cms_match:
                detected_cms = cms_match.group(1).strip()
                if not self.target_info.get("cms"):
                    self.target_info["cms"] = detected_cms
                    self._add_finding(
                        f"CMS Detected: {detected_cms}", "info",
                        f"CMSeeK identified {detected_cms} running on the target.",
                        evidence=stdout[:500], tool="cmseek",
                    )


import os
