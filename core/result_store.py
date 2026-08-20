#!/usr/bin/env python3
"""
Wolf Hunter - Result Store
Centralized storage for scan findings and auxiliary data.
"""

import json
import os
from datetime import datetime
from rich.console import Console

console = Console()


class ResultStore:
    """Store and manage all scan results, findings, and auxiliary data."""

    def __init__(self):
        self.findings = []
        self.data = {}
        self.scan_start = datetime.now()
        self.modules_run = []

    def add_finding(self, finding):
        """Add a single finding dict."""
        if "timestamp" not in finding:
            finding["timestamp"] = datetime.now().isoformat()
        self.findings.append(finding)

    def add_findings(self, findings_list):
        """Add a list of finding dicts."""
        for f in findings_list:
            self.add_finding(f)

    def add_data(self, key, data):
        """Store arbitrary scan data (open_ports, endpoints, technologies, etc.)."""
        self.data[key] = data

    def get_data(self, key, default=None):
        """Retrieve stored scan data."""
        return self.data.get(key, default)

    def get_all_findings(self):
        """Return all findings."""
        return self.findings

    def get_findings_by_severity(self, severity):
        """Return findings filtered by severity level."""
        return [f for f in self.findings if f.get("severity") == severity]

    def get_findings_by_module(self, module):
        """Return findings filtered by module name."""
        return [f for f in self.findings if f.get("module") == module]

    def get_statistics(self):
        """Return statistics dict with counts per severity, module, and OWASP category."""
        stats = {
            "total": len(self.findings),
            "by_severity": {},
            "by_module": {},
            "by_owasp": {},
            "risk_score": 0,
        }

        severity_weights = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}

        for sev in ["critical", "high", "medium", "low", "info"]:
            count = len([f for f in self.findings if f.get("severity") == sev])
            stats["by_severity"][sev] = count

        for f in self.findings:
            mod = f.get("module", "unknown")
            stats["by_module"][mod] = stats["by_module"].get(mod, 0) + 1

            owasp = f.get("owasp_category", "")
            if owasp:
                cat = owasp.split(":")[0] if ":" in owasp else owasp
                stats["by_owasp"][cat] = stats["by_owasp"].get(cat, 0) + 1

        # Calculate risk score (0-100)
        risk = 0
        for sev, weight in severity_weights.items():
            risk += stats["by_severity"].get(sev, 0) * weight
        stats["risk_score"] = min(100, risk)

        return stats

    def deduplicate(self):
        """Remove duplicate findings based on title + endpoint."""
        seen = set()
        unique = []
        for f in self.findings:
            key = (f.get("title", ""), f.get("endpoint", ""), f.get("module", ""))
            if key not in seen:
                seen.add(key)
                unique.append(f)
        self.findings = unique

    def save_to_json(self, filepath):
        """Persist all results to a JSON file."""
        data = {
            "scan_start": self.scan_start.isoformat(),
            "scan_end": datetime.now().isoformat(),
            "statistics": self.get_statistics(),
            "findings": self.findings,
            "data": {k: v for k, v in self.data.items() if _is_serializable(v)},
            "modules_run": self.modules_run,
        }
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, "w") as fh:
            json.dump(data, fh, indent=2, default=str)
        console.print(f"  [green]✓ Results saved to {filepath}[/]")

    def load_from_json(self, filepath):
        """Load results from a JSON file."""
        with open(filepath, "r") as fh:
            data = json.load(fh)
        self.findings = data.get("findings", [])
        self.data = data.get("data", {})
        self.modules_run = data.get("modules_run", [])


def _is_serializable(obj):
    """Check if object is JSON-serializable."""
    try:
        json.dumps(obj, default=str)
        return True
    except (TypeError, ValueError):
        return False
