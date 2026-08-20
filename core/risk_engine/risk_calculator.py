#!/usr/bin/env python3
"""
Wolf Hunter - Risk Calculator
Multi-factor risk scoring combining individual + chain + business impact.
"""

from rich.console import Console

console = Console()


class RiskCalculator:
    """Calculate overall risk score considering all factors."""

    def __init__(self):
        self.individual_risk = 0
        self.chain_risk = 0
        self.business_risk = 0
        self.overall_risk = 0

    def calculate_overall_risk(self, knowledge_graph, chains, trust_analyzer=None):
        """Calculate the overall risk score (0-100)."""

        # ── Individual Finding Risk ──
        sev_weights = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}
        individual = 0
        for node in knowledge_graph.nodes.values():
            individual += sev_weights.get(node.severity, 0)
        self.individual_risk = min(100, individual)

        # ── Chain Risk (bonus from confirmed chains) ──
        chain_bonus = 0
        confirmed_chains = [c for c in chains if c.status in ("CONFIRMED", "VALIDATED", "REPORTED")]
        for chain in confirmed_chains:
            chain_score = chain.scoring.get("overall_risk", 0)
            chain_bonus += chain_score * 0.3
        self.chain_risk = min(50, chain_bonus)

        # ── Trust Boundary Risk ──
        tb_risk = 0
        if trust_analyzer:
            for boundary in trust_analyzer.boundaries:
                tb_risk += boundary.severity_boost * 3
        tb_risk = min(20, tb_risk)

        # ── Business Impact ──
        biz_risk = 0
        for node in knowledge_graph.nodes.values():
            text = (node.title + " " + node.description).lower()
            if any(k in text for k in ["admin", "database", "credential", "financial", "production"]):
                biz_risk += 5
        self.business_risk = min(30, biz_risk)

        # ── Combined ──
        raw = (self.individual_risk * 0.4 +
               self.chain_risk * 0.3 +
               tb_risk * 0.1 +
               self.business_risk * 0.2)
        self.overall_risk = min(100, int(raw))

        return self.overall_risk

    def get_risk_rating(self):
        """Get human-readable risk rating."""
        if self.overall_risk >= 80:
            return "CRITICAL"
        elif self.overall_risk >= 60:
            return "HIGH"
        elif self.overall_risk >= 40:
            return "MEDIUM"
        elif self.overall_risk >= 20:
            return "LOW"
        return "INFORMATIONAL"

    def get_summary(self):
        return {
            "individual_risk": self.individual_risk,
            "chain_risk": self.chain_risk,
            "business_risk": self.business_risk,
            "overall_risk": self.overall_risk,
            "rating": self.get_risk_rating(),
        }
