#!/usr/bin/env python3
"""
Wolf Hunter - False Positive Engine
Actively attempts to disprove findings and chains.
For every proposed chain: "What could make this invalid?"
"""

from rich.console import Console

console = Console()


class FalsePositiveEngine:
    """Actively check for false positives in findings and chains."""

    def __init__(self, knowledge_graph):
        self.kg = knowledge_graph
        self.false_positive_checks = [
            self._check_response_anomaly,
            self._check_generic_error_pages,
            self._check_waf_interference,
            self._check_contradictory_evidence,
            self._check_confidence_threshold,
        ]

    def check_finding(self, node):
        """Run false-positive checks on a single finding. Returns (is_fp, reason)."""
        for check in self.false_positive_checks:
            is_fp, reason = check(node)
            if is_fp:
                return True, reason
        return False, ""

    def check_all_findings(self):
        """Check all findings for potential false positives. Returns list of suspected FPs."""
        fps = []
        for nid, node in self.kg.nodes.items():
            is_fp, reason = self.check_finding(node)
            if is_fp:
                fps.append({"id": nid, "title": node.title, "reason": reason})
                # Downgrade confidence
                node.confidence = max(0.1, node.confidence - 0.3)
        if fps:
            console.print(f"  [yellow]⚠ {len(fps)} potential false positive(s) detected[/]")
        return fps

    def check_chain(self, chain):
        """Check if a chain might be a false positive. Returns (is_fp, reasons)."""
        reasons = []

        nodes = [self.kg.get_node(nid) for nid in chain.steps if self.kg.get_node(nid)]
        if not nodes:
            return True, ["All nodes missing from graph"]

        # Check 1: All nodes are info/low with no real impact
        severities = [n.severity for n in nodes]
        if all(s in ("info", "low") for s in severities):
            all_impacts = set()
            for n in nodes:
                all_impacts.update(n.impact)
            if all_impacts <= {"unknown"}:
                reasons.append("All findings are low/info with no meaningful impact")

        # Check 2: Low confidence throughout
        avg_conf = sum(n.confidence for n in nodes) / len(nodes)
        if avg_conf < 0.3:
            reasons.append(f"Very low average confidence: {avg_conf:.2f}")

        # Check 3: No real evidence
        no_evidence = sum(1 for n in nodes if not n.evidence or len(str(n.evidence)) < 10)
        if no_evidence == len(nodes):
            reasons.append("No substantial evidence for any step")

        # Check 4: Missing edges between steps
        missing_edges = 0
        for i in range(len(chain.steps) - 1):
            has_edge = any(
                e.source == chain.steps[i] and e.target == chain.steps[i + 1]
                for e in self.kg.edges
            )
            if not has_edge:
                missing_edges += 1
        if missing_edges > 0:
            reasons.append(f"{missing_edges} step connection(s) have no supporting relationship")

        # Check 5: Contradictory auth requirements
        auth_required = [n.authentication_required for n in nodes]
        if any(auth_required) and not any(n.category == "authentication" for n in nodes):
            # Auth-required steps without auth weakness in chain
            reasons.append("Chain includes auth-required steps without auth bypass")

        return len(reasons) >= 2, reasons

    def _check_response_anomaly(self, node):
        """Check if evidence suggests response anomaly (custom 404, etc)."""
        evidence = str(node.evidence).lower()
        if any(k in evidence for k in ["404", "not found", "custom error", "default page"]):
            if node.severity in ("medium", "high", "critical"):
                return True, "Evidence may indicate custom error page rather than real vulnerability"
        return False, ""

    def _check_generic_error_pages(self, node):
        """Check for generic error page false positives."""
        evidence = str(node.evidence).lower()
        if "error" in evidence and len(evidence) < 30:
            return True, "Minimal evidence with error indicator - possible false positive"
        return False, ""

    def _check_waf_interference(self, node):
        """Check if WAF may have interfered with results."""
        evidence = str(node.evidence).lower()
        if any(k in evidence for k in ["blocked", "forbidden", "403", "waf", "firewall"]):
            return True, "Evidence suggests WAF interference"
        return False, ""

    def _check_contradictory_evidence(self, node):
        """Check for contradictory evidence within a finding."""
        if node.evidence_state == "THEORETICAL" and node.severity in ("high", "critical"):
            return True, "High/critical severity with only theoretical evidence"
        return False, ""

    def _check_confidence_threshold(self, node):
        """Very low confidence findings are suspect."""
        if node.confidence < 0.2 and node.severity != "info":
            return True, f"Very low confidence ({node.confidence:.2f}) for non-info finding"
        return False, ""
