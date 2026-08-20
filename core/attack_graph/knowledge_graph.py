#!/usr/bin/env python3
"""
Wolf Hunter - Vulnerability Knowledge Graph
Every finding becomes a node with structured metadata.
Edges represent relationships between findings (ENABLES, AMPLIFIES, etc.)
"""

import uuid
from datetime import datetime
from rich.console import Console

console = Console()

# ── Relationship Types ──
RELATIONSHIP_TYPES = [
    "ENABLES", "REQUIRES", "DEPENDS_ON", "AMPLIFIES", "BYPASSES",
    "LEADS_TO", "EXPOSES", "ESCALATES", "CORRELATES_WITH",
    "SHARES_ASSET", "SHARES_ENDPOINT", "SHARES_PARAMETER",
    "SHARES_IDENTITY", "SHARES_TECHNOLOGY",
]

# Only these relationships represent a real attacker progression (cause → effect).
# Chain detection traverses ONLY these, so SHARES_* correlation edges never create
# noisy pseudo-chains between unrelated findings on the same host.
CAUSAL_RELATIONSHIPS = {
    "ENABLES", "LEADS_TO", "BYPASSES", "ESCALATES",
    "EXPOSES", "AMPLIFIES", "REQUIRES", "DEPENDS_ON",
}


class KGNode:
    """A single vulnerability node with full structured metadata."""

    def __init__(self, finding_dict, node_id=None):
        self.id = node_id or finding_dict.get("id", f"VULN-{uuid.uuid4().hex[:6].upper()}")
        self.title = finding_dict.get("title", "")
        self.category = self._infer_category(finding_dict)
        self.cwe = finding_dict.get("cwe", self._auto_cwe(finding_dict))
        self.owasp = finding_dict.get("owasp_category", "")
        self.severity = finding_dict.get("severity", "info")
        self.confidence = finding_dict.get("confidence", self._auto_confidence(finding_dict))
        self.asset = finding_dict.get("asset", finding_dict.get("endpoint", ""))
        self.endpoint = finding_dict.get("endpoint", "")
        self.parameter = finding_dict.get("parameter", "")
        self.method = finding_dict.get("method", "")
        self.technology = finding_dict.get("technology", "")
        self.version = finding_dict.get("version", "")
        self.authentication_required = finding_dict.get("authentication_required", False)
        self.privilege_required = finding_dict.get("privilege_required", "none")
        self.impact = finding_dict.get("impact", self._infer_impact(finding_dict))
        self.evidence = finding_dict.get("evidence", "")
        self.evidence_state = finding_dict.get("evidence_state", "SUSPECTED")
        self.prerequisites = finding_dict.get("prerequisites", [])
        self.enables = finding_dict.get("enables", self._infer_enables(finding_dict))
        self.related_findings = finding_dict.get("related_findings", [])
        self.potential_chains = finding_dict.get("potential_chains", [])
        self.tool_used = finding_dict.get("tool_used", "")
        self.module = finding_dict.get("module", "")
        self.cvss_score = finding_dict.get("cvss_score", 0.0)
        self.cve_id = finding_dict.get("cve_id", "")
        self.remediation = finding_dict.get("remediation", "")
        self.description = finding_dict.get("description", "")
        self.timestamp = finding_dict.get("timestamp", datetime.now().isoformat())
        self.sources = [finding_dict.get("tool_used", "unknown")]
        self._raw = finding_dict

    def to_dict(self):
        """Serialize node to dict for JSON export."""
        return {
            "id": self.id, "title": self.title, "category": self.category,
            "cwe": self.cwe, "owasp": self.owasp, "severity": self.severity,
            "confidence": self.confidence, "asset": self.asset,
            "endpoint": self.endpoint, "parameter": self.parameter,
            "method": self.method, "technology": self.technology,
            "version": self.version, "authentication_required": self.authentication_required,
            "privilege_required": self.privilege_required, "impact": self.impact,
            "evidence": self.evidence, "evidence_state": self.evidence_state,
            "prerequisites": self.prerequisites, "enables": self.enables,
            "related_findings": self.related_findings,
            "potential_chains": self.potential_chains,
            "tool_used": self.tool_used, "module": self.module,
            "cvss_score": self.cvss_score, "cve_id": self.cve_id,
            "remediation": self.remediation, "description": self.description,
            "timestamp": self.timestamp, "sources": self.sources,
        }

    def _infer_category(self, f):
        t = (f.get("title", "") + " " + f.get("description", "")).lower()
        categories = {
            "injection": ["sqli", "sql injection", "xss", "command injection", "ssti", "xxe", "ldap", "nosql"],
            "authentication": ["auth", "login", "credential", "session", "jwt", "password", "brute"],
            "authorization": ["idor", "access control", "privilege", "authorization", "bypass"],
            "information_disclosure": ["disclosure", "exposed", "leak", "version", "debug", "stack trace"],
            "cryptographic": ["ssl", "tls", "cipher", "certificate", "crypto", "hsts", "https"],
            "misconfiguration": ["misconfiguration", "header", "cors", "directory listing", "default"],
            "vulnerable_component": ["cve-", "outdated", "vulnerable component", "known vulnerability"],
            "ssrf": ["ssrf", "server-side request"],
            "file_upload": ["file upload", "upload bypass"],
            "deserialization": ["deserializ", "serializ", "viewstate"],
        }
        for cat, keywords in categories.items():
            if any(k in t for k in keywords):
                return cat
        return "other"

    def _auto_cwe(self, f):
        t = (f.get("title", "") + " " + f.get("description", "")).lower()
        cwe_map = {
            "sql injection": "CWE-89", "xss": "CWE-79", "cross-site scripting": "CWE-79",
            "command injection": "CWE-78", "path traversal": "CWE-22", "directory traversal": "CWE-22",
            "ssrf": "CWE-918", "xxe": "CWE-611", "csrf": "CWE-352",
            "idor": "CWE-639", "open redirect": "CWE-601", "file upload": "CWE-434",
            "deserialization": "CWE-502", "ssti": "CWE-1336", "ldap injection": "CWE-90",
            "nosql injection": "CWE-943", "authentication": "CWE-287", "session": "CWE-384",
            "cors": "CWE-942", "clickjacking": "CWE-1021", "directory listing": "CWE-548",
            "information disclosure": "CWE-200", "default credential": "CWE-1392",
            "missing header": "CWE-693", "weak cipher": "CWE-326", "certificate": "CWE-295",
        }
        for keyword, cwe in cwe_map.items():
            if keyword in t:
                return cwe
        return ""

    def _auto_confidence(self, f):
        """Assign confidence based on evidence quality."""
        ev = str(f.get("evidence", ""))
        tool = f.get("tool_used", "")
        score = 0.5
        if ev and len(ev) > 50:
            score += 0.2
        if f.get("cve_id"):
            score += 0.15
        if tool in ("sqlmap", "nuclei", "nmap", "nikto", "wpscan", "sslscan", "sslyze"):
            score += 0.1
        if f.get("severity") in ("critical", "high"):
            score += 0.05
        return min(1.0, score)

    def _infer_impact(self, f):
        """Infer CIA impact from finding."""
        t = (f.get("title", "") + " " + f.get("description", "")).lower()
        impacts = []
        if any(k in t for k in ["disclosure", "exposed", "leak", "read", "dump", "exfiltrat"]):
            impacts.append("confidentiality")
        if any(k in t for k in ["injection", "modify", "tamper", "write", "upload", "delete"]):
            impacts.append("integrity")
        if any(k in t for k in ["dos", "denial", "crash", "flood", "resource"]):
            impacts.append("availability")
        if any(k in t for k in ["rce", "code execution", "command", "shell"]):
            impacts.extend(["confidentiality", "integrity", "availability"])
        return list(set(impacts)) or ["unknown"]

    def _infer_enables(self, f):
        """Infer what this finding enables."""
        t = (f.get("title", "") + " " + f.get("description", "")).lower()
        enables = []
        if any(k in t for k in ["information disclosure", "version", "technology"]):
            enables.extend(["targeted_exploit", "component_attack"])
        if any(k in t for k in ["auth", "login bypass", "credential", "default password"]):
            enables.extend(["authenticated_access", "privilege_escalation", "data_access"])
        if any(k in t for k in ["idor", "access control", "authorization"]):
            enables.extend(["horizontal_access", "data_exfiltration"])
        if any(k in t for k in ["ssrf"]):
            enables.extend(["internal_access", "cloud_metadata", "port_scanning"])
        if any(k in t for k in ["file upload"]):
            enables.extend(["web_shell", "rce"])
        if any(k in t for k in ["sqli", "sql injection"]):
            enables.extend(["data_exfiltration", "auth_bypass", "rce_via_db"])
        if any(k in t for k in ["xss"]):
            enables.extend(["session_hijack", "phishing", "keylogging"])
        if any(k in t for k in ["open port", "exposed service"]):
            enables.extend(["service_exploitation", "lateral_movement"])
        return enables


class KGEdge:
    """Relationship between two vulnerability nodes."""

    def __init__(self, source_id, target_id, relationship, confidence=0.5, evidence="", auto=True):
        self.source = source_id
        self.target = target_id
        self.relationship = relationship
        self.confidence = confidence
        self.evidence = evidence
        self.auto_generated = auto
        self.timestamp = datetime.now().isoformat()

    def to_dict(self):
        return {
            "source": self.source, "target": self.target,
            "relationship": self.relationship, "confidence": self.confidence,
            "evidence": self.evidence, "auto_generated": self.auto_generated,
        }


class VulnKnowledgeGraph:
    """Central vulnerability knowledge graph."""

    def __init__(self):
        self.nodes = {}      # id → KGNode
        self.edges = []      # list of KGEdge
        self._id_counter = 0

    def add_finding(self, finding_dict):
        """Add a finding as a node. Returns the node ID."""
        self._id_counter += 1
        node_id = f"VULN-{self._id_counter:04d}"
        node = KGNode(finding_dict, node_id)
        self.nodes[node_id] = node
        return node_id

    def add_edge(self, source_id, target_id, relationship, confidence=0.5, evidence=""):
        """Add a relationship edge between two nodes."""
        if relationship not in RELATIONSHIP_TYPES:
            return
        if source_id not in self.nodes or target_id not in self.nodes:
            return
        # Avoid duplicates
        for e in self.edges:
            if e.source == source_id and e.target == target_id and e.relationship == relationship:
                e.confidence = max(e.confidence, confidence)
                return
        self.edges.append(KGEdge(source_id, target_id, relationship, confidence, evidence))

    def get_node(self, node_id):
        return self.nodes.get(node_id)

    def get_neighbors(self, node_id, direction="outgoing", relationships=None):
        """Get connected nodes. direction: outgoing, incoming, both.
        If relationships (a set) is given, only edges of those types are returned."""
        results = []
        for e in self.edges:
            if relationships is not None and e.relationship not in relationships:
                continue
            if direction in ("outgoing", "both") and e.source == node_id:
                results.append((e.target, e.relationship, e.confidence))
            if direction in ("incoming", "both") and e.target == node_id:
                results.append((e.source, e.relationship, e.confidence))
        return results

    def get_edges_by_type(self, relationship):
        return [e for e in self.edges if e.relationship == relationship]

    def get_nodes_by_asset(self, asset):
        return [n for n in self.nodes.values() if asset in (n.asset or "")]

    def get_nodes_by_category(self, category):
        return [n for n in self.nodes.values() if n.category == category]

    def get_nodes_by_severity(self, severity):
        return [n for n in self.nodes.values() if n.severity == severity]

    def get_all_paths(self, start_id, max_depth=6, relationships=CAUSAL_RELATIONSHIPS):
        """Find all paths from a node using DFS over causal edges only (by default)."""
        paths = []
        self._dfs(start_id, [start_id], set(), paths, max_depth, relationships)
        return paths

    def _dfs(self, current, path, visited, paths, max_depth, relationships=CAUSAL_RELATIONSHIPS):
        if len(path) > max_depth:
            return
        neighbors = self.get_neighbors(current, "outgoing", relationships)
        if not neighbors and len(path) > 1:
            paths.append(list(path))
            return
        found_next = False
        for neighbor_id, rel, conf in neighbors:
            if neighbor_id not in visited:
                visited.add(neighbor_id)
                path.append(neighbor_id)
                self._dfs(neighbor_id, path, visited, paths, max_depth, relationships)
                path.pop()
                visited.discard(neighbor_id)
                found_next = True
        if not found_next and len(path) > 1:
            paths.append(list(path))

    def find_paths_to_impact(self, impact_type, max_depth=6, relationships=CAUSAL_RELATIONSHIPS):
        """Backward search: find all nodes that could lead to a given impact."""
        target_nodes = [n for n in self.nodes.values()
                        if impact_type in (n.impact or []) or impact_type in (n.enables or [])]
        paths = []
        for target in target_nodes:
            # Reverse DFS
            reverse_paths = []
            self._reverse_dfs(target.id, [target.id], set(), reverse_paths, max_depth, relationships)
            for p in reverse_paths:
                paths.append(list(reversed(p)))
        return paths

    def _reverse_dfs(self, current, path, visited, paths, max_depth, relationships=CAUSAL_RELATIONSHIPS):
        if len(path) > max_depth:
            return
        incoming = self.get_neighbors(current, "incoming", relationships)
        if not incoming and len(path) > 1:
            paths.append(list(path))
            return
        found = False
        for neighbor_id, rel, conf in incoming:
            if neighbor_id not in visited:
                visited.add(neighbor_id)
                path.append(neighbor_id)
                self._reverse_dfs(neighbor_id, path, visited, paths, max_depth)
                path.pop()
                visited.discard(neighbor_id)
                found = True
        if not found and len(path) > 1:
            paths.append(list(path))

    def get_statistics(self):
        return {
            "total_nodes": len(self.nodes),
            "total_edges": len(self.edges),
            "by_severity": {s: len(self.get_nodes_by_severity(s)) for s in ["critical", "high", "medium", "low", "info"]},
            "by_category": {},
            "edge_types": {},
        }

    def to_dict(self):
        return {
            "nodes": {nid: n.to_dict() for nid, n in self.nodes.items()},
            "edges": [e.to_dict() for e in self.edges],
            "statistics": self.get_statistics(),
        }
