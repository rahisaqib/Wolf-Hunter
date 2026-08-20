#!/usr/bin/env python3
"""
Wolf Hunter - Subdomain Takeover Module
Check for dangling DNS records and subdomain takeover using subfinder, amass, httpx.
"""

import re
import requests
from datetime import datetime
from rich.console import Console
from rich.panel import Panel

console = Console()

# Fingerprints for subdomain takeover (CNAME targets and their error signatures)
TAKEOVER_FINGERPRINTS = {
    "github.io":        "There isn't a GitHub Pages site here",
    "herokuapp.com":    "No such app",
    "s3.amazonaws.com": "NoSuchBucket",
    "cloudfront.net":   "Bad Request",
    "azurewebsites.net":"404 Web Site not found",
    "pantheon.io":      "404 error unknown site",
    "shopify.com":      "Sorry, this shop is currently unavailable",
    "tumblr.com":       "There's nothing here",
    "wordpress.com":    "Do you want to register",
    "ghost.io":         "The thing you were looking for is no longer here",
    "surge.sh":         "project not found",
    "bitbucket.io":     "Repository not found",
    "zendesk.com":      "Help Center Closed",
    "fastly.net":       "Fastly error: unknown domain",
    "helpjuice.com":    "We could not find what you",
    "helpscoutdocs.com":"No settings were found",
    "cargo.site":       "404 Not Found",
    "statuspage.io":    "You are being",
    "readme.io":        "Project doesnt exist",
    "netlify.app":      "Not Found",
    "fly.dev":          "404 Not Found",
    "vercel.app":       "404",
    "render.com":       "not found",
    "ngrok.io":         "Tunnel .* not found",
}


class SubdomainTakeover:
    """Check discovered subdomains for potential takeover."""

    def __init__(self, target, config, result_store, tool_executor):
        self.target = target
        self.config = config
        self.results = result_store
        self.executor = tool_executor
        self.findings = []
        self.target_info = config.get("target_info", {})
        self.url = self.target_info.get("url", target)
        self.hostname = self.target_info.get("hostname", "")
        self.subdomains = set()

    def run(self):
        console.print(Panel("[bold cyan]🌐 Running Subdomain Takeover Check[/]", border_style="cyan"))
        self._gather_subdomains()
        if self.subdomains:
            self._check_takeover()
            self._check_with_httpx()
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ Subdomain takeover check complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="A05:2021 - Security Misconfiguration", tool="SubTakeover", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "SubdomainTakeover", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url, "timestamp": datetime.now().isoformat(),
        })

    def _gather_subdomains(self):
        """Gather subdomains from previous results and additional tools."""
        # From recon results
        existing_subs = self.results.get_data("subdomains", [])
        for s in existing_subs:
            self.subdomains.add(s)

        mode = self.config.get("scan_mode", "standard")

        # Run subfinder if not already done. Advanced: -all (every source),
        # -recursive in deep mode, -timeout 30. -silent kept for line parsing.
        if not existing_subs and self.executor.is_available("subfinder"):
            domain = self.hostname
            # Extract root domain
            parts = domain.split(".")
            if len(parts) > 2:
                domain = ".".join(parts[-2:])
            subfinder_args = ["-d", domain, "-all", "-timeout", "30", "-silent"]
            if mode == "deep":
                subfinder_args.append("-recursive")
            subfinder_timeout = 300 if mode == "deep" else 150
            rc, stdout, _ = self.executor.run_tool("subfinder", subfinder_args, timeout=subfinder_timeout)
            if rc in (0, None) and stdout:
                for line in stdout.strip().splitlines():
                    line = line.strip()
                    if line and "." in line:
                        self.subdomains.add(line)

        # Run amass passively (kept passive for speed) but scale -timeout by mode and
        # add -brute in deep mode for a richer subdomain set.
        if self.executor.is_available("amass"):
            domain = self.hostname
            parts = domain.split(".")
            if len(parts) > 2:
                domain = ".".join(parts[-2:])
            amass_timeout_flag = "10" if mode == "deep" else ("3" if mode == "quick" else "5")
            amass_args = ["enum", "-passive", "-d", domain, "-timeout", amass_timeout_flag]
            if mode == "deep":
                amass_args.append("-brute")
            amass_run_timeout = 400 if mode == "deep" else 200
            rc, stdout, _ = self.executor.run_tool("amass", amass_args, timeout=amass_run_timeout)
            if rc in (0, None) and stdout:
                for line in stdout.strip().splitlines():
                    line = line.strip()
                    if line and "." in line:
                        self.subdomains.add(line)

        console.print(f"  [dim]Found {len(self.subdomains)} subdomain(s) to check[/]")

    def _check_takeover(self):
        """Check each subdomain for CNAME pointing to claimable services."""
        for subdomain in list(self.subdomains)[:50]:
            try:
                # DNS CNAME lookup
                import subprocess
                result = subprocess.run(["dig", "+short", "CNAME", subdomain], capture_output=True, text=True, timeout=10)
                cname = result.stdout.strip().rstrip(".")
                if not cname:
                    continue

                # Check if CNAME target matches known vulnerable services
                for service, fingerprint in TAKEOVER_FINGERPRINTS.items():
                    if service in cname.lower():
                        # Verify the service is unclaimed
                        try:
                            resp = requests.get(f"http://{subdomain}", timeout=10, allow_redirects=True,
                                                 headers={"User-Agent": "WolfHunter/1.0"})
                            if re.search(fingerprint, resp.text, re.IGNORECASE):
                                self._add_finding(
                                    f"Subdomain Takeover: {subdomain}", "critical",
                                    f"Subdomain {subdomain} has a dangling CNAME to {cname} ({service}). "
                                    f"The service is unclaimed and can be taken over.",
                                    evidence=f"Subdomain: {subdomain}\nCNAME: {cname}\nService: {service}\n"
                                              f"Fingerprint matched: {fingerprint}",
                                    remediation=f"Remove the DNS CNAME record for {subdomain} or claim the {service} resource.",
                                    cvss=9.0, endpoint=subdomain,
                                )
                        except requests.exceptions.ConnectionError:
                            # Connection refused = service is down = potentially claimable
                            self._add_finding(
                                f"Potential Subdomain Takeover: {subdomain}", "high",
                                f"Subdomain {subdomain} has CNAME to {cname} but the service is unreachable.",
                                evidence=f"Subdomain: {subdomain}\nCNAME: {cname}\nService: {service}\nConnection refused",
                                remediation=f"Remove the DNS CNAME record for {subdomain} or verify the {service} resource is active.",
                                cvss=7.5, endpoint=subdomain,
                            )
                        except Exception:
                            pass
            except Exception:
                continue

    def _check_with_httpx(self):
        """Use httpx to probe all subdomains for status codes."""
        if not self.executor.is_available("httpx") or not self.subdomains:
            return
        # Write subdomains to temp file
        import tempfile, os
        fd, tmp_path = tempfile.mkstemp(suffix=".txt", prefix="wh_subs_")
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(self.subdomains))

        rc, stdout, _ = self.executor.run_tool(
            "httpx", ["-l", tmp_path, "-silent", "-status-code", "-title", "-no-color"],
            timeout=180
        )
        if rc in (0, None) and stdout:
            alive = []
            for line in stdout.strip().splitlines():
                alive.append(line.strip())
            if alive:
                self.results.add_data("alive_subdomains", alive)
                self._add_finding(
                    f"Live Subdomains Discovered ({len(alive)})", "info",
                    f"httpx identified {len(alive)} live subdomains.",
                    evidence="\n".join(alive[:20]),
                    tool="httpx",
                )
        try:
            os.unlink(tmp_path)
        except Exception:
            pass
