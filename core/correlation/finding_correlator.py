#!/usr/bin/env python3
"""
Wolf Hunter - Finding Correlator
Detects relationships between findings across assets, endpoints,
technologies, parameters, and authentication boundaries.
"""

from rich.console import Console

console = Console()


class FindingCorrelator:
    """Cross-finding relationship detection engine."""

    def __init__(self, knowledge_graph):
        self.kg = knowledge_graph
        self.correlation_rules = [
            self._correlate_same_endpoint,
            self._correlate_same_asset,
            self._correlate_same_parameter,
            self._correlate_same_technology,
            self._correlate_auth_to_protected,
            self._correlate_info_disclosure_to_exploit,
            self._correlate_injection_chain,
            self._correlate_ssrf_to_internal,
            self._correlate_credential_to_access,
            self._correlate_misconfiguration_to_exploit,
            self._correlate_upload_to_rce,
            self._correlate_xss_to_session,
            self._correlate_sqli_to_data,
            self._correlate_traversal_to_disclosure,
            self._correlate_subdomain_to_phishing,
        ]

    def correlate_all(self):
        """Run all correlation rules. Returns count of new edges."""
        initial_edges = len(self.kg.edges)
        console.print("  [cyan]Running 15 correlation rules...[/]")

        for rule in self.correlation_rules:
            try:
                rule()
            except Exception as e:
                console.print(f"  [yellow]⚠ Correlation rule error: {e}[/]")

        new_edges = len(self.kg.edges) - initial_edges
        console.print(f"  [green]✓ Created {new_edges} relationship edges[/]")
        return new_edges

    def _correlate_same_endpoint(self):
        """Findings on the same endpoint share context."""
        by_endpoint = {}
        for nid, node in self.kg.nodes.items():
            ep = node.endpoint
            if ep:
                by_endpoint.setdefault(ep, []).append(nid)
        for ep, node_ids in by_endpoint.items():
            if len(node_ids) > 1:
                for i in range(len(node_ids)):
                    for j in range(i + 1, len(node_ids)):
                        self.kg.add_edge(node_ids[i], node_ids[j], "SHARES_ENDPOINT", 0.7,
                                          f"Both findings on endpoint: {ep}")

    def _correlate_same_asset(self):
        """Findings on the same asset are related."""
        by_asset = {}
        for nid, node in self.kg.nodes.items():
            asset = node.asset
            if asset:
                by_asset.setdefault(asset, []).append(nid)
        for asset, node_ids in by_asset.items():
            if len(node_ids) > 1:
                for i in range(len(node_ids)):
                    for j in range(i + 1, len(node_ids)):
                        self.kg.add_edge(node_ids[i], node_ids[j], "SHARES_ASSET", 0.5)

    def _correlate_same_parameter(self):
        """Findings on the same parameter may indicate deeper issue."""
        by_param = {}
        for nid, node in self.kg.nodes.items():
            if node.parameter:
                by_param.setdefault(node.parameter, []).append(nid)
        for param, node_ids in by_param.items():
            if len(node_ids) > 1:
                for i in range(len(node_ids)):
                    for j in range(i + 1, len(node_ids)):
                        self.kg.add_edge(node_ids[i], node_ids[j], "SHARES_PARAMETER", 0.8,
                                          f"Both affect parameter: {param}")

    def _correlate_same_technology(self):
        """Findings involving the same technology."""
        by_tech = {}
        for nid, node in self.kg.nodes.items():
            if node.technology:
                by_tech.setdefault(node.technology.lower(), []).append(nid)
        for tech, node_ids in by_tech.items():
            if len(node_ids) > 1:
                for i in range(len(node_ids)):
                    for j in range(i + 1, len(node_ids)):
                        self.kg.add_edge(node_ids[i], node_ids[j], "SHARES_TECHNOLOGY", 0.6)

    def _correlate_auth_to_protected(self):
        """Auth weakness → access to protected resources."""
        auth_nodes = [n for n in self.kg.nodes.values() if n.category == "authentication"]
        protected_nodes = [n for n in self.kg.nodes.values()
                           if n.authentication_required or n.category in ("authorization", "application_logic")]
        for auth in auth_nodes:
            for protected in protected_nodes:
                if auth.id != protected.id:
                    self.kg.add_edge(auth.id, protected.id, "ENABLES", 0.7,
                                      f"Auth weakness could enable access to protected resource")

    def _correlate_info_disclosure_to_exploit(self):
        """Info disclosure → targeted exploit."""
        info_nodes = [n for n in self.kg.nodes.values() if n.category == "information_disclosure"]
        vuln_nodes = [n for n in self.kg.nodes.values() if n.category == "vulnerable_component" or n.cve_id]
        for info in info_nodes:
            for vuln in vuln_nodes:
                if info.id != vuln.id:
                    # Check if info discloses the technology the vuln affects
                    if (info.technology and vuln.technology and
                            info.technology.lower() == vuln.technology.lower()):
                        self.kg.add_edge(info.id, vuln.id, "LEADS_TO", 0.8,
                                          f"Info disclosure reveals technology with known vulnerability")
                    else:
                        self.kg.add_edge(info.id, vuln.id, "AMPLIFIES", 0.4)

    def _correlate_injection_chain(self):
        """Injection findings can chain together."""
        injection_nodes = [n for n in self.kg.nodes.values() if n.category == "injection"]
        auth_nodes = [n for n in self.kg.nodes.values() if n.category == "authentication"]
        for inj in injection_nodes:
            if "sqli" in inj.title.lower() or "sql injection" in inj.title.lower():
                for auth in auth_nodes:
                    self.kg.add_edge(inj.id, auth.id, "BYPASSES", 0.7,
                                      "SQL injection can bypass authentication")

    def _correlate_ssrf_to_internal(self):
        """SSRF enables internal service access."""
        ssrf_nodes = [n for n in self.kg.nodes.values() if n.category == "ssrf"]
        internal_nodes = [n for n in self.kg.nodes.values()
                          if any(k in (n.title + n.description).lower()
                                 for k in ["internal", "localhost", "metadata", "admin"])]
        for ssrf in ssrf_nodes:
            for internal in internal_nodes:
                if ssrf.id != internal.id:
                    self.kg.add_edge(ssrf.id, internal.id, "ENABLES", 0.8,
                                      "SSRF provides access to internal resources")

    def _correlate_credential_to_access(self):
        """Leaked credentials → authenticated access."""
        cred_nodes = [n for n in self.kg.nodes.values()
                      if any(k in (n.title + n.description).lower()
                             for k in ["credential", "password", "api key", "token leak", "secret"])]
        access_nodes = [n for n in self.kg.nodes.values()
                        if any(k in n.enables for k in ["authenticated_access", "data_access"])]
        for cred in cred_nodes:
            for access in access_nodes:
                if cred.id != access.id:
                    self.kg.add_edge(cred.id, access.id, "ENABLES", 0.85,
                                      "Leaked credentials enable authenticated access")

    def _correlate_misconfiguration_to_exploit(self):
        """Misconfiguration → exploitation path."""
        misconfig_nodes = [n for n in self.kg.nodes.values() if n.category == "misconfiguration"]
        exploit_nodes = [n for n in self.kg.nodes.values()
                         if n.severity in ("critical", "high") and n.category != "misconfiguration"]
        for mc in misconfig_nodes:
            for exp in exploit_nodes:
                if mc.id != exp.id and mc.asset == exp.asset:
                    self.kg.add_edge(mc.id, exp.id, "AMPLIFIES", 0.5,
                                      "Misconfiguration amplifies exploit impact")

    def _correlate_upload_to_rce(self):
        """File upload → RCE. Mark capabilities on the node (no self-loop edge)."""
        upload_nodes = [n for n in self.kg.nodes.values() if n.category == "file_upload"]
        for upload in upload_nodes:
            for cap in ("web_shell", "rce"):
                if cap not in upload.enables:
                    upload.enables.append(cap)
            # Link the upload to any node that represents code execution / web shell.
            rce_nodes = [n for n in self.kg.nodes.values()
                         if n.id != upload.id and (
                             "rce" in (n.enables or []) or "web_shell" in (n.enables or [])
                             or any(k in (n.title + n.description).lower()
                                    for k in ["rce", "code execution", "web shell", "shell"]))]
            for rce in rce_nodes:
                self.kg.add_edge(upload.id, rce.id, "LEADS_TO", 0.6,
                                  "File upload can lead to RCE via web shell")

    def _correlate_xss_to_session(self):
        """XSS → session hijack."""
        xss_nodes = [n for n in self.kg.nodes.values()
                     if "xss" in n.title.lower() or "cross-site scripting" in n.title.lower()]
        session_nodes = [n for n in self.kg.nodes.values()
                         if any(k in (n.title + n.description).lower()
                                for k in ["session", "cookie", "httponly"])]
        for xss in xss_nodes:
            for session in session_nodes:
                if xss.id != session.id:
                    self.kg.add_edge(xss.id, session.id, "ENABLES", 0.75,
                                      "XSS enables session hijacking")

    def _correlate_sqli_to_data(self):
        """SQLi → data exfiltration."""
        sqli_nodes = [n for n in self.kg.nodes.values()
                      if "sqli" in n.title.lower() or "sql injection" in n.title.lower()]
        data_nodes = [n for n in self.kg.nodes.values()
                      if any(k in (n.title + n.description).lower()
                             for k in ["data", "user", "pii", "personal", "sensitive"])]
        for sqli in sqli_nodes:
            for data in data_nodes:
                if sqli.id != data.id:
                    self.kg.add_edge(sqli.id, data.id, "EXPOSES", 0.8,
                                      "SQL injection exposes database data")

    def _correlate_traversal_to_disclosure(self):
        """Path traversal → source code / config disclosure."""
        trav_nodes = [n for n in self.kg.nodes.values()
                      if any(k in n.title.lower() for k in ["traversal", "lfi", "local file"])]
        file_nodes = [n for n in self.kg.nodes.values()
                      if any(k in (n.title + n.description).lower()
                             for k in [".env", "config", "source", "backup", ".git"])]
        for trav in trav_nodes:
            for file_n in file_nodes:
                if trav.id != file_n.id:
                    self.kg.add_edge(trav.id, file_n.id, "LEADS_TO", 0.7,
                                      "Path traversal leads to file disclosure")

    def _correlate_subdomain_to_phishing(self):
        """Subdomain takeover → phishing."""
        sub_nodes = [n for n in self.kg.nodes.values()
                     if "subdomain" in n.title.lower() or "takeover" in n.title.lower()]
        for sub in sub_nodes:
            # Auto-add enables
            if "phishing" not in sub.enables:
                sub.enables.append("phishing")
                sub.enables.append("credential_theft")
