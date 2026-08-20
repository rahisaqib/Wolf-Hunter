#!/usr/bin/env python3
"""
Wolf Hunter - SCA Analyzer Module
Software Composition Analysis: detect outdated/vulnerable libraries and components.
"""

import re
import requests
from datetime import datetime
from bs4 import BeautifulSoup
from rich.console import Console
from rich.panel import Panel

console = Console()

# Known vulnerable library versions (library, vulnerable_versions, cve, severity, cvss)
KNOWN_VULNERABLE = [
    ("jQuery", ["1.", "2.", "3.0.", "3.1.", "3.2.", "3.3.", "3.4."], "CVE-2020-11022", "medium", 6.1,
     "jQuery < 3.5.0 is vulnerable to XSS via HTML manipulation."),
    ("jQuery", ["1.6.", "1.7.", "1.8.", "1.9.", "1.10.", "1.11.", "1.12."], "CVE-2015-9251", "medium", 6.1,
     "jQuery < 2.0 has multiple XSS vulnerabilities."),
    ("Angular", ["1.0", "1.1", "1.2", "1.3", "1.4", "1.5"], "CVE-2020-7676", "high", 7.5,
     "AngularJS 1.x is end-of-life and has multiple security issues."),
    ("Bootstrap", ["2.", "3.0.", "3.1.", "3.2.", "3.3."], "CVE-2019-8331", "medium", 6.1,
     "Bootstrap < 3.4.1 has XSS vulnerabilities in tooltip/popover."),
    ("Bootstrap", ["4.0.", "4.1.", "4.2.", "4.3.0"], "CVE-2019-8331", "medium", 6.1,
     "Bootstrap < 4.3.1 has XSS vulnerabilities."),
    ("lodash", ["4.0.", "4.1.", "4.2.", "4.3.", "4.4.", "4.5.", "4.6.", "4.7.", "4.8.", "4.9.",
                "4.10.", "4.11.", "4.12.", "4.13.", "4.14.", "4.15.", "4.16.", "4.17.0", "4.17.1",
                "4.17.2", "4.17.3", "4.17.4", "4.17.5", "4.17.6", "4.17.7", "4.17.8",
                "4.17.9", "4.17.10", "4.17.11", "4.17.12", "4.17.13", "4.17.14",
                "4.17.15", "4.17.16", "4.17.17", "4.17.18", "4.17.19", "4.17.20"],
     "CVE-2021-23337", "critical", 7.2, "lodash < 4.17.21 has command injection via template."),
    ("moment.js", ["2.0.", "2.1.", "2.2.", "2.3.", "2.4.", "2.5.", "2.6.", "2.7.", "2.8.",
                    "2.9.", "2.10.", "2.11.", "2.12.", "2.13.", "2.14.", "2.15.", "2.16.",
                    "2.17.", "2.18.", "2.19.", "2.20.", "2.21.", "2.22.", "2.23.", "2.24.",
                    "2.25.", "2.26.", "2.27.", "2.28.", "2.29.0", "2.29.1", "2.29.2", "2.29.3"],
     "CVE-2022-31129", "high", 7.5, "moment.js < 2.29.4 has ReDoS vulnerability."),
    ("Vue.js", ["2.0.", "2.1.", "2.2.", "2.3.", "2.4.", "2.5.0", "2.5.1", "2.5.2", "2.5.3"],
     "CVE-2018-6341", "medium", 6.1, "Vue.js < 2.5.4 has XSS vulnerability."),
    ("React", ["0.", "15.", "16.0", "16.1", "16.2", "16.3"], "CVE-2018-6341", "medium", 5.0,
     "Older React versions may have XSS through dangerouslySetInnerHTML."),
    ("TinyMCE", ["4.", "5.0", "5.1", "5.2", "5.3", "5.4", "5.5", "5.6", "5.7", "5.8", "5.9"],
     "CVE-2022-23494", "medium", 6.1, "TinyMCE < 5.10.0 has XSS vulnerabilities."),
    ("CKEditor", ["4.0", "4.1", "4.2", "4.3", "4.4", "4.5", "4.6", "4.7", "4.8", "4.9",
                   "4.10", "4.11", "4.12", "4.13", "4.14", "4.15", "4.16"],
     "CVE-2021-33829", "medium", 6.1, "CKEditor 4 < 4.16.2 has XSS vulnerability."),
]


class SCAAnalyzer:
    """Software Composition Analysis — detect vulnerable components."""

    def __init__(self, target, config, result_store, tool_executor):
        self.target = target
        self.config = config
        self.results = result_store
        self.executor = tool_executor
        self.findings = []
        self.target_info = config.get("target_info", {})
        self.url = self.target_info.get("url", target)
        self.session = requests.Session()
        self.session.verify = False
        self.session.headers.update({"User-Agent": "WolfHunter/1.0"})

    def run(self):
        console.print(Panel("[bold cyan]📦 Running Software Composition Analysis (SCA)[/]", border_style="cyan"))
        self._detect_js_libraries()
        self._check_server_versions()
        self._check_package_json()
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ SCA complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="A06:2021 - Vulnerable & Outdated Components", tool="SCA", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "SCAAnalyzer", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url, "timestamp": datetime.now().isoformat(),
        })

    def _detect_js_libraries(self):
        """Detect JavaScript libraries and their versions from HTML source."""
        try:
            resp = self.session.get(self.url, timeout=15)
            html = resp.text
        except Exception:
            return

        detected = {}

        # jQuery
        jq = re.search(r'jquery[.-](\d+\.\d+\.\d+)', html, re.IGNORECASE)
        if jq:
            detected["jQuery"] = jq.group(1)
        # Bootstrap
        bs = re.search(r'bootstrap[.-](\d+\.\d+\.\d+)', html, re.IGNORECASE)
        if bs:
            detected["Bootstrap"] = bs.group(1)
        # Angular
        ng = re.search(r'angular[.-](\d+\.\d+\.\d+)', html, re.IGNORECASE)
        if ng:
            detected["Angular"] = ng.group(1)
        # Vue
        vue = re.search(r'vue[.-](\d+\.\d+\.\d+)', html, re.IGNORECASE)
        if vue:
            detected["Vue.js"] = vue.group(1)
        # React
        react = re.search(r'react[.-](\d+\.\d+\.\d+)', html, re.IGNORECASE)
        if react:
            detected["React"] = react.group(1)
        # Lodash
        lodash = re.search(r'lodash[.-](\d+\.\d+\.\d+)', html, re.IGNORECASE)
        if lodash:
            detected["lodash"] = lodash.group(1)
        # Moment.js
        moment = re.search(r'moment[.-](\d+\.\d+\.\d+)', html, re.IGNORECASE)
        if moment:
            detected["moment.js"] = moment.group(1)

        # Also check inline script tags
        soup = BeautifulSoup(html, "html.parser")
        for script in soup.find_all("script"):
            src = script.get("src", "")
            for lib in ["jQuery", "Bootstrap", "Angular", "Vue.js", "React", "lodash", "moment.js", "TinyMCE", "CKEditor"]:
                if lib.lower().replace(".", "").replace(" ", "") in src.lower().replace(".", "").replace(" ", ""):
                    ver = re.search(r'(\d+\.\d+\.\d+)', src)
                    if ver and lib not in detected:
                        detected[lib] = ver.group(1)

        self.results.add_data("js_libraries", detected)

        # Check against known vulnerabilities
        for lib_name, version in detected.items():
            for vuln_lib, vuln_versions, cve, severity, cvss, desc in KNOWN_VULNERABLE:
                if lib_name.lower() == vuln_lib.lower():
                    if any(version.startswith(v) for v in vuln_versions):
                        self._add_finding(
                            f"Vulnerable Component: {lib_name} {version}", severity,
                            f"{desc}",
                            evidence=f"Library: {lib_name}\nVersion: {version}\nCVE: {cve}",
                            remediation=f"Update {lib_name} to the latest stable version.",
                            cvss=cvss, cve=cve,
                        )
                        break

    def _check_server_versions(self):
        """Check detected server software against known vulnerable versions."""
        server = self.target_info.get("server", "")
        powered_by = self.target_info.get("powered_by", "")

        # Check for known vulnerable server versions
        if "Apache" in server:
            ver = re.search(r'Apache/(\d+\.\d+\.\d+)', server)
            if ver:
                v = ver.group(1)
                # Apache < 2.4.50 has path traversal
                parts = v.split(".")
                if len(parts) >= 3 and int(parts[0]) == 2 and int(parts[1]) == 4 and int(parts[2]) < 50:
                    self._add_finding(
                        f"Outdated Apache Version: {v}", "high",
                        f"Apache {v} may have known vulnerabilities including path traversal.",
                        evidence=f"Server: {server}",
                        remediation="Update Apache to the latest stable version.",
                        cvss=7.5, cve="CVE-2021-41773",
                    )

        if "nginx" in server.lower():
            ver = re.search(r'nginx/(\d+\.\d+\.\d+)', server, re.IGNORECASE)
            if ver:
                v = ver.group(1)
                parts = v.split(".")
                if len(parts) >= 2 and int(parts[0]) == 1 and int(parts[1]) < 20:
                    self._add_finding(
                        f"Outdated Nginx Version: {v}", "medium",
                        f"Nginx {v} may have known vulnerabilities.",
                        evidence=f"Server: {server}",
                        remediation="Update Nginx to the latest stable version.",
                        cvss=5.0,
                    )

        if "PHP" in powered_by:
            ver = re.search(r'PHP/(\d+\.\d+)', powered_by)
            if ver:
                v = ver.group(1)
                major, minor = v.split(".")
                if int(major) < 8 or (int(major) == 8 and int(minor) < 1):
                    self._add_finding(
                        f"Outdated PHP Version: {v}", "high",
                        f"PHP {v} is outdated and may have known security vulnerabilities.",
                        evidence=f"X-Powered-By: {powered_by}",
                        remediation="Update PHP to the latest supported version (8.1+).",
                        cvss=7.0,
                    )

    def _check_package_json(self):
        """Check if package.json is accessible (information disclosure)."""
        try:
            resp = self.session.get(f"{self.url}/package.json", timeout=10)
            if resp.status_code == 200:
                try:
                    pkg = resp.json()
                    deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
                    if deps:
                        self._add_finding(
                            "package.json Exposed", "high",
                            f"The package.json file is publicly accessible, revealing {len(deps)} dependencies.",
                            evidence=f"Dependencies: {list(deps.keys())[:15]}",
                            remediation="Restrict access to package.json from the web server.",
                            owasp="A05:2021 - Security Misconfiguration", cvss=5.0,
                        )
                except Exception:
                    pass
        except Exception:
            pass
