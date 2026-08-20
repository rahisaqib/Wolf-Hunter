#!/usr/bin/env python3
"""
Wolf Hunter - Hypothesis Engine
Generates, ranks, and tracks attack hypotheses based on discovered findings.
"""

import uuid
from datetime import datetime
from rich.console import Console
from rich.table import Table

console = Console()

# Hypothesis templates: (trigger_category, hypothesis_text, expected_evidence, validation_method)
HYPOTHESIS_TEMPLATES = [
    ("information_disclosure", "Could this information disclosure help identify an exploitable component?",
     "Version/technology details matching known CVEs", "search_exploitdb"),
    ("authentication", "Could this authentication weakness allow access to protected endpoints?",
     "Access to admin/API endpoints without valid credentials", "test_protected_endpoints"),
    ("authorization", "Could this authorization issue allow access to other users' resources?",
     "Data belonging to different user/role returned", "test_idor_patterns"),
    ("injection", "Could this injection point lead to data exfiltration?",
     "Database content returned in response", "expand_injection_tests"),
    ("ssrf", "Could this SSRF reach internal services or cloud metadata?",
     "Internal service response or cloud credentials", "test_internal_targets"),
    ("misconfiguration", "Could this misconfiguration expose additional attack surface?",
     "New endpoints, credentials, or config data discovered", "enumerate_from_misconfig"),
    ("cryptographic", "Could this crypto weakness enable session hijacking?",
     "Session token predictable or interceptable", "test_session_security"),
    ("file_upload", "Could this upload bypass lead to code execution?",
     "Uploaded file executed on server", "test_upload_execution"),
    ("vulnerable_component", "Could this vulnerable component be exploited remotely?",
     "Known exploit successful", "verify_exploit_applicability"),
    ("authentication", "Could default/weak credentials provide admin access?",
     "Admin panel accessible with guessed credentials", "test_common_credentials"),
]


class Hypothesis:
    """A single attack hypothesis."""

    def __init__(self, description, trigger_finding_id=""):
        self.id = f"HYPO-{uuid.uuid4().hex[:6].upper()}"
        self.description = description
        self.trigger_finding = trigger_finding_id
        self.reason = ""
        self.prerequisites = []
        self.relevant_findings = []
        self.expected_evidence = ""
        self.safe_validation_method = ""
        self.potential_impact = ""
        self.confidence = 0.0
        self.status = "PROPOSED"   # PROPOSED → TESTING → VALIDATED → INVALIDATED
        self.result_evidence = ""
        self.created_at = datetime.now().isoformat()

    def to_dict(self):
        return {
            "id": self.id, "description": self.description,
            "trigger_finding": self.trigger_finding,
            "reason": self.reason, "prerequisites": self.prerequisites,
            "relevant_findings": self.relevant_findings,
            "expected_evidence": self.expected_evidence,
            "safe_validation_method": self.safe_validation_method,
            "potential_impact": self.potential_impact,
            "confidence": self.confidence, "status": self.status,
            "result_evidence": self.result_evidence,
        }


class HypothesisEngine:
    """Generate and rank attack hypotheses."""

    def __init__(self, knowledge_graph):
        self.kg = knowledge_graph
        self.hypotheses = []
        self.tested_hypotheses = set()

    def generate_hypotheses(self):
        """Generate hypotheses from all findings in the knowledge graph."""
        console.print("  [cyan]Generating attack hypotheses...[/]")

        for node_id, node in self.kg.nodes.items():
            # Template-based hypotheses
            for trigger_cat, description, expected, method in HYPOTHESIS_TEMPLATES:
                if node.category == trigger_cat:
                    hypo = Hypothesis(description, node_id)
                    hypo.reason = f"Finding '{node.title}' ({node.severity}) is a {trigger_cat} issue"
                    hypo.relevant_findings = [node_id]
                    hypo.expected_evidence = expected
                    hypo.safe_validation_method = method
                    hypo.potential_impact = ", ".join(node.enables) if node.enables else "Unknown"

                    # Calculate initial confidence
                    hypo.confidence = self._initial_confidence(node)

                    self.hypotheses.append(hypo)

            # Cross-finding hypotheses
            self._generate_cross_finding_hypotheses(node)

        # Deduplicate similar hypotheses
        self._deduplicate_hypotheses()

        console.print(f"  [green]✓ Generated {len(self.hypotheses)} hypothesis(es)[/]")
        return self.hypotheses

    def _generate_cross_finding_hypotheses(self, node):
        """Generate hypotheses based on relationships between findings."""
        neighbors = self.kg.get_neighbors(node.id, "outgoing")
        for neighbor_id, rel, conf in neighbors:
            neighbor = self.kg.get_node(neighbor_id)
            if not neighbor:
                continue

            if rel == "ENABLES":
                hypo = Hypothesis(
                    f"Could '{node.title}' enable exploitation of '{neighbor.title}'?",
                    node.id,
                )
                hypo.reason = f"{rel} relationship detected between findings"
                hypo.relevant_findings = [node.id, neighbor_id]
                hypo.confidence = conf * 0.8
                hypo.potential_impact = f"Chain: {node.severity} → {neighbor.severity}"
                self.hypotheses.append(hypo)

            elif rel == "AMPLIFIES":
                hypo = Hypothesis(
                    f"Could '{node.title}' amplify the impact of '{neighbor.title}'?",
                    node.id,
                )
                hypo.reason = f"{rel} relationship: combined impact exceeds individual"
                hypo.relevant_findings = [node.id, neighbor_id]
                hypo.confidence = conf * 0.6
                self.hypotheses.append(hypo)

    def _initial_confidence(self, node):
        """Calculate initial hypothesis confidence from finding evidence."""
        base = 0.3
        if node.evidence and len(str(node.evidence)) > 50:
            base += 0.2
        if node.cvss_score and node.cvss_score >= 7.0:
            base += 0.15
        if node.cve_id:
            base += 0.1
        if node.evidence_state in ("VALIDATED", "CONFIRMED"):
            base += 0.2
        return min(1.0, base)

    def _deduplicate_hypotheses(self):
        """Remove near-duplicate hypotheses."""
        seen = set()
        unique = []
        for h in self.hypotheses:
            key = (h.description, tuple(sorted(h.relevant_findings)))
            if key not in seen:
                seen.add(key)
                unique.append(h)
        self.hypotheses = unique

    def rank_hypotheses(self):
        """Rank hypotheses by value. Returns sorted list."""
        for hypo in self.hypotheses:
            hypo._score = self._calculate_score(hypo)
        self.hypotheses.sort(key=lambda h: h._score, reverse=True)
        return self.hypotheses

    def _calculate_score(self, hypo):
        """Score a hypothesis for prioritization."""
        score = 0.0

        # Relevance: based on trigger finding severity
        trigger = self.kg.get_node(hypo.trigger_finding)
        if trigger:
            sev_scores = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
            score += sev_scores.get(trigger.severity, 0) * 2

        # Probability: based on confidence
        score += hypo.confidence * 5

        # Potential impact
        if "critical" in (hypo.potential_impact or "").lower():
            score += 5
        elif "high" in (hypo.potential_impact or "").lower():
            score += 3

        # Chain potential: more related findings = higher chain potential
        score += len(hypo.relevant_findings) * 1.5

        # Penalty for already tested
        if hypo.id in self.tested_hypotheses:
            score -= 10

        return score

    def get_top_hypotheses(self, n=5):
        """Get top N ranked hypotheses."""
        self.rank_hypotheses()
        return self.hypotheses[:n]

    def mark_tested(self, hypo_id, status, evidence=""):
        """Mark a hypothesis as tested."""
        self.tested_hypotheses.add(hypo_id)
        for h in self.hypotheses:
            if h.id == hypo_id:
                h.status = status
                h.result_evidence = evidence
                break

    def display_hypotheses(self, hypotheses=None):
        """Display hypotheses in terminal."""
        hypos = hypotheses or self.hypotheses[:10]
        if not hypos:
            return

        table = Table(title="🧠 Attack Hypotheses", show_lines=True, border_style="cyan")
        table.add_column("ID", style="dim", min_width=12)
        table.add_column("Hypothesis", min_width=50)
        table.add_column("Confidence", justify="center")
        table.add_column("Status", justify="center")

        for h in hypos:
            conf = f"{h.confidence * 100:.0f}%"
            status_colors = {"PROPOSED": "cyan", "TESTING": "yellow", "VALIDATED": "green", "INVALIDATED": "red"}
            color = status_colors.get(h.status, "white")
            table.add_row(h.id, h.description[:60], conf, f"[{color}]{h.status}[/]")
        console.print(table)

    def get_summary(self):
        return {
            "total": len(self.hypotheses),
            "proposed": sum(1 for h in self.hypotheses if h.status == "PROPOSED"),
            "validated": sum(1 for h in self.hypotheses if h.status == "VALIDATED"),
            "invalidated": sum(1 for h in self.hypotheses if h.status == "INVALIDATED"),
        }
