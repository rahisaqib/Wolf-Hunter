#!/usr/bin/env python3
"""
Wolf Hunter - Trust Boundary Analyzer
Identifies trust boundaries and detects when findings cross them.
"""

from rich.console import Console

console = Console()

# Trust zones ordered from least to most privileged
TRUST_ZONES = [
    "internet",
    "dmz",
    "web_application",
    "api_gateway",
    "authentication_boundary",
    "application_logic",
    "internal_service",
    "database",
    "admin_interface",
    "infrastructure",
    "os_system",
]

# Map finding categories/keywords to their trust zone
ZONE_INDICATORS = {
    "internet": ["external", "public", "open port", "exposed service", "subdomain"],
    "web_application": ["web", "http", "html", "page", "form", "upload", "cookie", "header"],
    "api_gateway": ["api", "graphql", "rest", "endpoint", "/api/", "swagger"],
    "authentication_boundary": ["login", "auth", "session", "jwt", "credential", "password", "sso"],
    "application_logic": ["business logic", "workflow", "idor", "access control", "authorization"],
    "internal_service": ["ssrf", "internal", "localhost", "127.0.0.1", "10.", "192.168.", "172."],
    "database": ["sql", "database", "mysql", "postgres", "mongo", "redis", "dump"],
    "admin_interface": ["admin", "dashboard", "management", "control panel", "wp-admin"],
    "infrastructure": ["docker", "kubernetes", "k8s", "cloud", "aws", "azure", "container"],
    "os_system": ["rce", "command execution", "shell", "root", "system", "/etc/passwd"],
}


class TrustBoundary:
    """A trust boundary between two zones."""

    def __init__(self, from_zone, to_zone):
        self.from_zone = from_zone
        self.to_zone = to_zone
        self.crossings = []  # finding IDs that cross this boundary

    @property
    def severity_boost(self):
        """How much crossing this boundary increases risk."""
        from_idx = TRUST_ZONES.index(self.from_zone) if self.from_zone in TRUST_ZONES else 0
        to_idx = TRUST_ZONES.index(self.to_zone) if self.to_zone in TRUST_ZONES else 0
        diff = to_idx - from_idx
        if diff >= 4:
            return 2.0
        elif diff >= 2:
            return 1.5
        elif diff >= 1:
            return 1.0
        return 0.0


class TrustBoundaryAnalyzer:
    """Analyze trust boundary crossings in the vulnerability graph."""

    def __init__(self):
        self.boundaries = []
        self.zone_assignments = {}  # node_id → zone

    def assign_zone(self, node):
        """Determine which trust zone a finding belongs to."""
        text = f"{node.title} {node.description} {node.endpoint} {node.category}".lower()

        # Check from most privileged to least
        for zone in reversed(TRUST_ZONES):
            indicators = ZONE_INDICATORS.get(zone, [])
            if any(ind in text for ind in indicators):
                self.zone_assignments[node.id] = zone
                return zone

        self.zone_assignments[node.id] = "web_application"
        return "web_application"

    def detect_crossings(self, knowledge_graph):
        """Detect all trust boundary crossings in the graph."""
        self.boundaries = []

        # Assign zones to all nodes
        for node_id, node in knowledge_graph.nodes.items():
            self.assign_zone(node)

        # Check edges for boundary crossings
        for edge in knowledge_graph.edges:
            src_zone = self.zone_assignments.get(edge.source, "web_application")
            tgt_zone = self.zone_assignments.get(edge.target, "web_application")

            if src_zone != tgt_zone:
                src_idx = TRUST_ZONES.index(src_zone) if src_zone in TRUST_ZONES else 0
                tgt_idx = TRUST_ZONES.index(tgt_zone) if tgt_zone in TRUST_ZONES else 0

                # Crossing into a more privileged zone
                if tgt_idx > src_idx:
                    boundary = TrustBoundary(src_zone, tgt_zone)
                    boundary.crossings.append(edge.source)
                    boundary.crossings.append(edge.target)
                    self.boundaries.append(boundary)

        return self.boundaries

    def get_crossing_severity_boost(self, chain_node_ids):
        """Calculate severity boost for a chain based on trust boundary crossings."""
        if not chain_node_ids or len(chain_node_ids) < 2:
            return 0.0

        total_boost = 0.0
        for i in range(len(chain_node_ids) - 1):
            src_zone = self.zone_assignments.get(chain_node_ids[i], "web_application")
            tgt_zone = self.zone_assignments.get(chain_node_ids[i + 1], "web_application")
            if src_zone != tgt_zone:
                src_idx = TRUST_ZONES.index(src_zone) if src_zone in TRUST_ZONES else 0
                tgt_idx = TRUST_ZONES.index(tgt_zone) if tgt_zone in TRUST_ZONES else 0
                if tgt_idx > src_idx:
                    total_boost += (tgt_idx - src_idx) * 0.5

        return min(3.0, total_boost)

    def get_chain_zone_progression(self, chain_node_ids):
        """Return the zone progression for a chain."""
        return [self.zone_assignments.get(nid, "unknown") for nid in chain_node_ids]

    def get_summary(self):
        """Return summary of trust boundary crossings."""
        return {
            "total_crossings": len(self.boundaries),
            "zone_assignments": dict(self.zone_assignments),
            "crossings": [
                {"from": b.from_zone, "to": b.to_zone,
                 "boost": b.severity_boost, "nodes": b.crossings}
                for b in self.boundaries
            ],
        }
