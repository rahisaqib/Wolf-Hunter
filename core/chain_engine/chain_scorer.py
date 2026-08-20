#!/usr/bin/env python3
"""
Wolf Hunter - Chain Scorer
Evidence-based multi-factor chain severity scoring.
"""

from rich.console import Console

console = Console()


class ChainScorer:
    """Score attack chains using multiple factors."""

    def __init__(self, trust_analyzer=None):
        self.trust_analyzer = trust_analyzer

    def score_chain(self, chain, knowledge_graph):
        """Calculate detailed chain score. Returns scoring dict."""
        nodes = [knowledge_graph.get_node(nid) for nid in chain.steps if knowledge_graph.get_node(nid)]
        if not nodes:
            return {}

        scoring = {}

        # ── Exploitability (0-10) ──
        cvss_scores = [n.cvss_score for n in nodes if n.cvss_score]
        avg_cvss = sum(cvss_scores) / len(cvss_scores) if cvss_scores else 5.0
        scoring["exploitability_score"] = min(10, avg_cvss)

        # ── Privilege Gain (0-10) ──
        priv_levels = {"none": 0, "low": 1, "user": 2, "elevated": 3, "admin": 4, "system": 5}
        priv_values = []
        for n in nodes:
            text = (n.title + " " + n.description).lower()
            if any(k in text for k in ["admin", "root", "system"]):
                priv_values.append(5)
            elif any(k in text for k in ["privilege", "escalat", "elevated"]):
                priv_values.append(4)
            elif any(k in text for k in ["auth", "login", "session"]):
                priv_values.append(2)
            else:
                priv_values.append(0)
        priv_gain = max(priv_values) - min(priv_values) if priv_values else 0
        scoring["privilege_gain"] = min(10, priv_gain * 2)

        # ── Data Exposure (0-10) ──
        data_keywords = {"pii": 8, "credential": 9, "password": 9, "api key": 8, "secret": 8,
                          "financial": 9, "database": 7, "dump": 8, "personal": 7, "sensitive": 7}
        data_score = 0
        for n in nodes:
            text = (n.title + " " + n.description).lower()
            for keyword, val in data_keywords.items():
                if keyword in text:
                    data_score = max(data_score, val)
        scoring["data_exposure"] = data_score

        # ── Auth Bypass (0-10) ──
        auth_bypass = 0
        for n in nodes:
            if n.category == "authentication" or "bypass" in (n.title + n.description).lower():
                auth_bypass = 8
                break
        scoring["auth_bypass"] = auth_bypass

        # ── Remote Reachability (0-10) ──
        remote = 8  # Default: web vulns are remote
        for n in nodes:
            if any(k in (n.title + n.description).lower() for k in ["local", "physical"]):
                remote = 3
        scoring["remote_reachability"] = remote

        # ── Attack Surface (0-10) ──
        unique_endpoints = len(set(n.endpoint for n in nodes if n.endpoint))
        scoring["attack_surface"] = min(10, unique_endpoints * 2)

        # ── Blast Radius (0-10) ──
        impacts = set()
        for n in nodes:
            impacts.update(n.impact)
        scoring["blast_radius"] = min(10, len(impacts) * 3)

        # ── Business Impact (0-10) ──
        biz_keywords = {"admin": 8, "financial": 9, "payment": 9, "production": 8,
                         "customer": 8, "database": 7, "infrastructure": 8}
        biz_score = 0
        for n in nodes:
            text = (n.title + " " + n.description).lower()
            for keyword, val in biz_keywords.items():
                if keyword in text:
                    biz_score = max(biz_score, val)
        scoring["business_impact"] = biz_score

        # ── Chain Confidence (0-10) ──
        avg_conf = sum(n.confidence for n in nodes) / len(nodes) if nodes else 0.5
        # Check edge evidence
        edge_confs = []
        for i in range(len(chain.steps) - 1):
            for e in knowledge_graph.edges:
                if e.source == chain.steps[i] and e.target == chain.steps[i + 1]:
                    edge_confs.append(e.confidence)
                    break
            else:
                edge_confs.append(0.3)
        avg_edge_conf = sum(edge_confs) / len(edge_confs) if edge_confs else 0.5
        scoring["chain_confidence"] = min(10, (avg_conf * 5 + avg_edge_conf * 5))

        # ── Penalties ──
        penalties = 0
        # Unverified assumptions
        theoretical_steps = sum(1 for n in nodes if n.evidence_state in ("THEORETICAL", "SUSPECTED"))
        penalties += theoretical_steps * 0.5
        # Missing prerequisites
        missing_prereqs = sum(1 for n in nodes if n.prerequisites and not all(
            any(knowledge_graph.get_node(nid) for nid in n.prerequisites if nid in knowledge_graph.nodes)
            for _ in [None]
        ))
        penalties += missing_prereqs * 0.3
        # Weak evidence
        weak_evidence = sum(1 for n in nodes if not n.evidence or len(str(n.evidence)) < 20)
        penalties += weak_evidence * 0.2
        scoring["penalties"] = min(5, penalties)

        # ── Overall Risk (0-100) ──
        factor_weights = {
            "exploitability_score": 0.20,
            "privilege_gain": 0.15,
            "data_exposure": 0.15,
            "auth_bypass": 0.10,
            "remote_reachability": 0.05,
            "attack_surface": 0.05,
            "blast_radius": 0.10,
            "business_impact": 0.10,
            "chain_confidence": 0.10,
        }
        raw_score = sum(scoring.get(k, 0) * w for k, w in factor_weights.items())
        overall = max(0, min(100, (raw_score * 10) - scoring["penalties"] * 5))
        scoring["overall_risk"] = round(overall, 1)

        # ── Final Severity ──
        if overall >= 80:
            scoring["severity"] = "critical"
        elif overall >= 60:
            scoring["severity"] = "high"
        elif overall >= 40:
            scoring["severity"] = "medium"
        elif overall >= 20:
            scoring["severity"] = "low"
        else:
            scoring["severity"] = "info"

        # ── Explanation ──
        top_factors = sorted(
            [(k, v) for k, v in scoring.items()
             if k in factor_weights and v > 5],
            key=lambda x: x[1], reverse=True,
        )
        explanation_parts = [f"Overall Risk Score: {overall:.1f}/100"]
        for factor, value in top_factors[:4]:
            explanation_parts.append(f"  - {factor.replace('_', ' ').title()}: {value:.1f}/10")
        if scoring["penalties"] > 0:
            explanation_parts.append(f"  - Penalties: -{scoring['penalties']:.1f}")
        scoring["explanation"] = "\n".join(explanation_parts)

        # Apply to chain
        chain.scoring = scoring
        chain.severity = scoring["severity"]
        chain.confidence = scoring["chain_confidence"] / 10.0

        return scoring

    def score_all_chains(self, chains, knowledge_graph):
        """Score all chains and return sorted by overall risk."""
        for chain in chains:
            self.score_chain(chain, knowledge_graph)

        chains.sort(key=lambda c: c.scoring.get("overall_risk", 0), reverse=True)
        return chains
