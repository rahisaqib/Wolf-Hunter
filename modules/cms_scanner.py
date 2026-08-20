#!/usr/bin/env python3
"""
Wolf Hunter - CMS Scanner Module
Deep CMS scanning using droopescan, wpscan, joomscan, cmseek — all in one place.
"""

import re
from datetime import datetime
from rich.console import Console
from rich.panel import Panel

console = Console()


class CMSScanner:
    """Comprehensive CMS detection and vulnerability scanning."""

    def __init__(self, target, config, result_store, tool_executor):
        self.target = target
        self.config = config
        self.results = result_store
        self.executor = tool_executor
        self.findings = []
        self.target_info = config.get("target_info", {})
        self.url = self.target_info.get("url", target)
        self.cms = self.target_info.get("cms", "").lower()

    def run(self):
        console.print(Panel("[bold cyan]🔎 Running CMS Scanner[/]", border_style="cyan"))
        self._run_droopescan()
        self._deep_wordpress_scan()
        self._deep_joomla_scan()
        self._drupal_scan()
        self._magento_scan()
        self._cms_version_check()
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ CMS scan complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="A06:2021 - Vulnerable & Outdated Components", tool="CMS Scanner", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "CMSScanner", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url, "timestamp": datetime.now().isoformat(),
        })

    def _run_droopescan(self):
        """Run droopescan for multi-CMS scanning."""
        if not self.executor.is_available("droopescan"):
            return
        console.print("  [cyan]Running droopescan...[/]")
        rc, stdout, _ = self.executor.run_tool("droopescan", ["scan", "-u", self.url, "-t", "8"], timeout=180)
        if rc in (0, None) and stdout:
            self.results.add_data("droopescan", stdout)
            if "possible version" in stdout.lower() or "plugins found" in stdout.lower():
                self._add_finding(
                    "CMS Detected by DroopeScan", "info",
                    "DroopeScan detected CMS installation with version/plugin information.",
                    evidence=stdout[:500], tool="droopescan",
                )

    def _deep_wordpress_scan(self):
        """Thorough WordPress scanning with wpscan."""
        if self.cms != "wordpress" and not self._detect_wordpress():
            return
        if not self.executor.is_available("wpscan"):
            return

        console.print("  [cyan]Running deep WordPress scan...[/]")
        import os
        api_token = os.environ.get("WPSCAN_API_TOKEN", "")
        mode = self.config.get("scan_mode", "standard")

        # Full enumeration: vulnerable + all plugins/themes, timthumbs, config
        # backups, db exports, users, media. Keep token/format (parser-friendly).
        args = ["--url", self.url,
                "--enumerate", "vp,ap,vt,at,tt,cb,dbe,u,m",
                "--no-banner", "--format", "cli"]
        if api_token:
            args.extend(["--api-token", api_token])
        args.append("--random-user-agent")
        if mode == "deep":
            # Deep: aggressive plugin detection, drop --stealthy for completeness.
            args.extend(["--plugins-detection", "aggressive",
                         "--plugins-version-detection", "aggressive"])
        else:
            # Standard: aggressive detection but stay stealthy.
            args.extend(["--detection-mode", "aggressive", "--stealthy"])

        timeout = {"quick": 300, "standard": 900, "deep": 1800}.get(mode, 900)
        rc, stdout, _ = self.executor.run_tool("wpscan", args, timeout=timeout)
        if rc in (0, None) and stdout:
            self.results.add_data("wpscan_full", stdout)

            # Parse vulnerabilities
            vuln_sections = re.findall(r'\[!\].*?(?=\n\n|\Z)', stdout, re.DOTALL)
            for section in vuln_sections:
                if "vulnerability" in section.lower() or "CVE" in section:
                    cve = re.search(r"(CVE-\d{4}-\d+)", section)
                    self._add_finding(
                        f"WordPress Vulnerability: {section.split(chr(10))[0][:60]}", "high",
                        section[:300], evidence=section[:500], tool="wpscan",
                        cve=cve.group(1) if cve else "", cvss=7.0,
                        remediation="Update WordPress core, themes, and all plugins.",
                    )

            # Parse users
            users = re.findall(r'\|\s+(\w+)\s+\|', stdout)
            if users:
                self.results.add_data("wp_users", list(set(users)))

            # Check xmlrpc
            if "XML-RPC seems to be enabled" in stdout:
                self._add_finding(
                    "WordPress XML-RPC Enabled", "medium",
                    "XML-RPC is enabled, allowing brute force amplification and DDoS attacks.",
                    evidence="XML-RPC endpoint accessible",
                    remediation="Disable XML-RPC if not needed. Use .htaccess to block xmlrpc.php.",
                    owasp="A05:2021 - Security Misconfiguration", cvss=5.0, tool="wpscan",
                )

    def _deep_joomla_scan(self):
        """Deep Joomla scanning."""
        if self.cms != "joomla" and not self._detect_joomla():
            return
        if not self.executor.is_available("joomscan"):
            return
        console.print("  [cyan]Running deep Joomla scan...[/]")
        rc, stdout, _ = self.executor.run_tool("joomscan", ["-u", self.url, "--enumerate-components"], timeout=300)
        if rc in (0, None) and stdout:
            self.results.add_data("joomscan_full", stdout)
            if "oops" in stdout.lower() or "vulnerability" in stdout.lower():
                self._add_finding(
                    "Joomla Vulnerabilities Detected", "high",
                    "JoomScan found potential vulnerabilities.",
                    evidence=stdout[:500], tool="joomscan", cvss=7.0,
                    remediation="Update Joomla and all extensions.",
                )

    def _drupal_scan(self):
        """Check for Drupal and test for known vulnerabilities."""
        import requests
        try:
            resp = requests.get(self.url + "/CHANGELOG.txt", timeout=10, verify=False,
                                 headers={"User-Agent": "WolfHunter/1.0"})
            if resp.status_code == 200 and "drupal" in resp.text.lower():
                version = re.search(r"Drupal\s+([\d.]+)", resp.text)
                if version:
                    v = version.group(1)
                    self._add_finding(
                        f"Drupal Version Disclosed: {v}", "medium",
                        f"Drupal version {v} detected via CHANGELOG.txt.",
                        evidence=f"Version: {v}",
                        remediation="Restrict access to CHANGELOG.txt. Keep Drupal updated.",
                        cvss=5.0,
                    )
                    # Check for Drupalgeddon
                    parts = v.split(".")
                    if len(parts) >= 2 and int(parts[0]) <= 7:
                        self._add_finding(
                            f"Drupal {v} — Potentially Vulnerable to Drupalgeddon", "critical",
                            "Drupal 7.x may be vulnerable to SA-CORE-2014-005 (Drupalgeddon).",
                            evidence=f"Version: {v}", cvss=9.8, cve="CVE-2014-3704",
                            remediation="Update Drupal to the latest version immediately.",
                        )
        except Exception:
            pass

    def _magento_scan(self):
        """Check for Magento installation."""
        import requests
        magento_indicators = ["/skin/frontend/", "/js/mage/", "/app/etc/local.xml"]
        for path in magento_indicators:
            try:
                resp = requests.get(self.url + path, timeout=10, verify=False,
                                     headers={"User-Agent": "WolfHunter/1.0"})
                if resp.status_code == 200:
                    if path == "/app/etc/local.xml" and "crypt_key" in resp.text.lower():
                        self._add_finding(
                            "Magento Configuration File Exposed", "critical",
                            "Magento local.xml configuration file is publicly accessible, exposing database credentials.",
                            evidence=f"URL: {self.url + path}", cvss=9.0,
                            remediation="Restrict access to /app/etc/local.xml immediately.",
                        )
                    else:
                        self._add_finding(
                            "Magento Installation Detected", "info",
                            f"Magento e-commerce platform detected via {path}.",
                            evidence=f"URL: {self.url + path}",
                        )
                    break
            except Exception:
                continue

    def _cms_version_check(self):
        """Generic CMS version check via common version files."""
        import requests
        version_files = [
            ("/readme.html", "WordPress"),
            ("/wp-includes/version.php", "WordPress"),
            ("/administrator/manifests/files/joomla.xml", "Joomla"),
            ("/CHANGELOG.txt", "Drupal"),
            ("/INSTALL.txt", "Drupal"),
            ("/typo3/sysext/core/ext_emconf.php", "TYPO3"),
            ("/sites/all/modules/", "Drupal"),
            ("/user/login", "Drupal"),
        ]
        for path, cms_name in version_files:
            try:
                resp = requests.get(self.url + path, timeout=10, verify=False,
                                     headers={"User-Agent": "WolfHunter/1.0"})
                if resp.status_code == 200 and len(resp.text) > 50:
                    version = re.search(r'(?:version|Version)["\s:=]+(\d+[\d.]+)', resp.text)
                    if version:
                        self._add_finding(
                            f"{cms_name} Version Disclosed: {version.group(1)}", "low",
                            f"{cms_name} version {version.group(1)} detected via {path}.",
                            evidence=f"Version: {version.group(1)}\nFile: {path}",
                            remediation=f"Restrict access to {path}. Keep {cms_name} updated.",
                            cvss=3.0,
                        )
                        break
            except Exception:
                continue

    def _detect_wordpress(self):
        """Quick WordPress detection."""
        import requests
        try:
            resp = requests.get(self.url, timeout=10, verify=False,
                                 headers={"User-Agent": "WolfHunter/1.0"})
            return "wp-content" in resp.text or "wp-includes" in resp.text
        except Exception:
            return False

    def _detect_joomla(self):
        """Quick Joomla detection."""
        import requests
        try:
            resp = requests.get(self.url, timeout=10, verify=False,
                                 headers={"User-Agent": "WolfHunter/1.0"})
            return "/media/jui/" in resp.text or "/administrator/" in resp.text
        except Exception:
            return False
