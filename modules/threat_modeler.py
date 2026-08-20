#!/usr/bin/env python3
"""
Wolf Hunter - Threat Modeler Module
STRIDE analysis, attack surface enumeration, and threat model generation.
"""

from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()


class ThreatModeler:
    """Generate threat model from scan results using STRIDE methodology."""

    def __init__(self, target, config, result_store, tool_executor):
        self.target = target
        self.config = config
        self.results = result_store
        self.executor = tool_executor
        self.findings = []
        self.target_info = config.get("target_info", {})
        self.url = self.target_info.get("url", target)

    def run(self):
        console.print(Panel("[bold cyan]🗺️  Running Threat Modeling[/]", border_style="cyan"))
        self._enumerate_attack_surface()
        self._stride_analysis()
        self._generate_threat_model()
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ Threat modeling complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="A04:2021 - Insecure Design", tool="Threat Modeler", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "ThreatModeler", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url, "timestamp": datetime.now().isoformat(),
        })

    def _enumerate_attack_surface(self):
        """Compile attack surface from all scan data."""
        surface = {
            "entry_points": [],
            "data_stores": [],
            "external_services": [],
            "auth_mechanisms": [],
            "trust_boundaries": [],
        }

        # Entry points
        endpoints = self.results.get_data("endpoints", {})
        open_ports = self.results.get_data("open_ports", [])
        forms = self.results.get_data("forms", [])
        api_eps = self.results.get_data("api_endpoints_detail", [])

        surface["entry_points"].extend([f"HTTP Endpoint: {p}" for p in endpoints.get("all", [])[:20]])
        surface["entry_points"].extend([f"Port {p['port']}/{p['service']}" for p in open_ports[:10]])
        surface["entry_points"].extend([f"Form: {f['action']}" for f in forms[:10]])
        surface["entry_points"].extend([f"API: {e['path']}" for e in api_eps[:10]])

        # Data stores (inferred)
        techs = self.target_info.get("technologies", [])
        for tech in techs:
            if any(db in tech.lower() for db in ["mysql", "postgres", "mongo", "redis", "sqlite"]):
                surface["data_stores"].append(tech)

        # Auth mechanisms
        login_pages = self.results.get_data("login_pages", endpoints.get("login_pages", []))
        if login_pages:
            surface["auth_mechanisms"].append("Form-based authentication")
        if self.target_info.get("is_https"):
            surface["trust_boundaries"].append("HTTPS/TLS encryption boundary")

        self.results.add_data("attack_surface", surface)

        # Display
        table = Table(title="Attack Surface Summary", show_lines=False, border_style="cyan")
        table.add_column("Category", style="bold cyan")
        table.add_column("Count", justify="center")
        table.add_row("Entry Points", str(len(surface["entry_points"])))
        table.add_row("Data Stores", str(len(surface["data_stores"])))
        table.add_row("Auth Mechanisms", str(len(surface["auth_mechanisms"])))
        table.add_row("Open Ports", str(len(open_ports)))
        table.add_row("Forms", str(len(forms)))
        table.add_row("API Endpoints", str(len(api_eps)))
        console.print(table)

    def _stride_analysis(self):
        """Apply STRIDE threat classification to findings."""
        all_findings = self.results.get_all_findings()
        stride = {
            "Spoofing": {"count": 0, "keywords": ["authentication", "credential", "session", "login", "brute", "default password"]},
            "Tampering": {"count": 0, "keywords": ["injection", "xss", "sqli", "manipulation", "tampering", "modification"]},
            "Repudiation": {"count": 0, "keywords": ["logging", "monitoring", "audit", "log"]},
            "Information Disclosure": {"count": 0, "keywords": ["disclosure", "leak", "exposed", "information", "verbose", "debug"]},
            "Denial of Service": {"count": 0, "keywords": ["rate limit", "dos", "resource", "timeout", "flood"]},
            "Elevation of Privilege": {"count": 0, "keywords": ["privilege", "escalation", "admin", "root", "rce", "code execution", "access control"]},
        }

        for finding in all_findings:
            text = (finding.get("title", "") + " " + finding.get("description", "")).lower()
            for threat_type, data in stride.items():
                if any(kw in text for kw in data["keywords"]):
                    data["count"] += 1

        table = Table(title="STRIDE Threat Analysis", show_lines=True, border_style="red")
        table.add_column("Threat Type", style="bold")
        table.add_column("Findings", justify="center")
        table.add_column("Risk Level", justify="center")

        for threat_type, data in stride.items():
            count = data["count"]
            if count == 0:
                risk = "[green]Low[/]"
            elif count <= 3:
                risk = "[yellow]Medium[/]"
            else:
                risk = "[red]High[/]"
            table.add_row(threat_type, str(count), risk)

        self.results.add_data("stride_analysis", {k: v["count"] for k, v in stride.items()})
        console.print(table)

        # Generate findings for high-risk STRIDE categories
        for threat_type, data in stride.items():
            if data["count"] == 0:
                self._add_finding(
                    f"STRIDE: {threat_type} - No Coverage", "info",
                    f"No findings related to {threat_type} threats were detected. Consider manual testing.",
                    remediation=f"Perform targeted testing for {threat_type} threats.",
                )

    def _generate_threat_model(self):
        """Generate and store the complete threat model."""
        threat_model = {
            "target": self.url,
            "attack_surface": self.results.get_data("attack_surface", {}),
            "stride": self.results.get_data("stride_analysis", {}),
            "owasp_coverage": self.results.get_data("owasp_coverage", {}),
            "total_findings": len(self.results.get_all_findings()),
            "critical_findings": len(self.results.get_findings_by_severity("critical")),
            "high_findings": len(self.results.get_findings_by_severity("high")),
        }
        self.results.add_data("threat_model", threat_model)
