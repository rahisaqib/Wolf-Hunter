#!/usr/bin/env python3
"""
Wolf Hunter - Asset Mapper
Maps findings to assets, endpoints, technologies, identities, and components.
Creates a unified asset inventory from scan data.
"""

from rich.console import Console
from rich.table import Table

console = Console()


class AssetMapper:
    """Build and maintain an asset map from scan findings."""

    def __init__(self):
        self.assets = {}          # hostname/IP → asset info
        self.endpoints = {}       # full URL → endpoint info
        self.technologies = {}    # technology name → {version, findings}
        self.identities = {}      # user/role → identity info
        self.components = {}      # component name → component info

    def map_finding(self, node):
        """Map a single finding node to assets, endpoints, technologies."""
        # ── Asset mapping ──
        asset = node.asset or node.endpoint
        if asset:
            host = self._extract_host(asset)
            if host:
                if host not in self.assets:
                    self.assets[host] = {
                        "host": host, "findings": [], "severity_max": "info",
                        "technologies": set(), "endpoints": set(),
                    }
                self.assets[host]["findings"].append(node.id)
                if node.endpoint:
                    self.assets[host]["endpoints"].add(node.endpoint)
                if node.technology:
                    self.assets[host]["technologies"].add(node.technology)
                # Update max severity
                sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
                if sev_order.get(node.severity, 0) > sev_order.get(self.assets[host]["severity_max"], 0):
                    self.assets[host]["severity_max"] = node.severity

        # ── Endpoint mapping ──
        if node.endpoint:
            ep = node.endpoint
            if ep not in self.endpoints:
                self.endpoints[ep] = {
                    "url": ep, "findings": [], "parameters": set(),
                    "methods": set(), "technologies": set(),
                }
            self.endpoints[ep]["findings"].append(node.id)
            if node.parameter:
                self.endpoints[ep]["parameters"].add(node.parameter)
            if node.method:
                self.endpoints[ep]["methods"].add(node.method)
            if node.technology:
                self.endpoints[ep]["technologies"].add(node.technology)

        # ── Technology mapping ──
        if node.technology:
            tech = node.technology.lower()
            if tech not in self.technologies:
                self.technologies[tech] = {
                    "name": node.technology, "version": node.version,
                    "findings": [], "cves": [],
                }
            self.technologies[tech]["findings"].append(node.id)
            if node.cve_id and node.cve_id not in self.technologies[tech]["cves"]:
                self.technologies[tech]["cves"].append(node.cve_id)
            if node.version and not self.technologies[tech]["version"]:
                self.technologies[tech]["version"] = node.version

    def map_all(self, knowledge_graph):
        """Map all findings in the knowledge graph."""
        for nid, node in knowledge_graph.nodes.items():
            self.map_finding(node)
        console.print(f"  [green]✓ Asset map: {len(self.assets)} hosts, "
                      f"{len(self.endpoints)} endpoints, {len(self.technologies)} technologies[/]")

    def _extract_host(self, url_or_asset):
        """Extract hostname from URL or asset string."""
        if "://" in url_or_asset:
            host = url_or_asset.split("://")[1].split("/")[0].split(":")[0]
            return host
        if "/" in url_or_asset:
            return url_or_asset.split("/")[0]
        return url_or_asset

    def get_assets_at_risk(self):
        """Get assets sorted by risk."""
        sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        sorted_assets = sorted(
            self.assets.values(),
            key=lambda a: sev_order.get(a["severity_max"], 0),
            reverse=True,
        )
        return sorted_assets

    def get_high_risk_endpoints(self):
        """Get endpoints with the most findings."""
        return sorted(
            self.endpoints.values(),
            key=lambda e: len(e["findings"]),
            reverse=True,
        )[:20]

    def get_vulnerable_technologies(self):
        """Get technologies with known CVEs."""
        return {k: v for k, v in self.technologies.items() if v["cves"]}

    def display_asset_summary(self):
        """Display asset summary in terminal."""
        table = Table(title="🗺  Asset Map", show_lines=True, border_style="cyan")
        table.add_column("Host", style="bold", min_width=25)
        table.add_column("Findings", justify="center")
        table.add_column("Max Severity", justify="center")
        table.add_column("Endpoints", justify="center")
        table.add_column("Technologies", min_width=20)

        sev_colors = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "blue", "info": "dim"}
        for asset in self.get_assets_at_risk()[:10]:
            sev = asset["severity_max"]
            techs = ", ".join(list(asset["technologies"])[:3]) if asset["technologies"] else "—"
            table.add_row(
                asset["host"], str(len(asset["findings"])),
                f"[{sev_colors.get(sev, 'white')}]{sev.upper()}[/]",
                str(len(asset["endpoints"])), techs,
            )
        console.print(table)

    def get_summary(self):
        return {
            "total_assets": len(self.assets),
            "total_endpoints": len(self.endpoints),
            "total_technologies": len(self.technologies),
            "assets_at_risk": [a["host"] for a in self.get_assets_at_risk()[:5]],
            "vulnerable_technologies": list(self.get_vulnerable_technologies().keys()),
        }
