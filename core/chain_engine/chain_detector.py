#!/usr/bin/env python3
"""
Wolf Hunter - Context-Aware Chain Detector
Replaces keyword-matching with graph-based attack-chain discovery.
Forward search: What does this finding enable?
Backward search: What paths lead to admin/data/RCE?
"""

import uuid
from datetime import datetime
from rich.console import Console
from rich.table import Table

console = Console()

# High-value impact targets to search backwards from
IMPACT_TARGETS = [
    "rce", "remote_code_execution", "data_exfiltration", "admin_access",
    "authenticated_access", "privilege_escalation", "credential_theft",
    "session_hijack", "web_shell", "internal_access", "data_access",
]


class AttackChain:
    """A discovered attack chain with full metadata."""

    def __init__(self, chain_id=None):
        self.chain_id = chain_id or f"CHAIN-{uuid.uuid4().hex[:6].upper()}"
        self.title = ""
        self.entry_point = ""
        self.steps = []           # list of node IDs
        self.step_details = []    # list of node dicts
        self.required_conditions = []
        self.privilege_progression = []
        self.trust_boundary_crossings = []
        self.final_impact = []
        self.confidence = 0.0
        self.severity = "info"
        self.individual_severity = "info"
        self.chain_severity = "info"
        self.evidence = []
        self.attack_narrative = ""
        self.root_cause = ""
        self.status = "DISCOVERED"   # DISCOVERED → HYPOTHESIZED → PARTIALLY_VALIDATED → VALIDATED → CONFIRMED → REPORTED / INVALIDATED
        self.scoring = {}
        self.why_escalated = ""
        self.created_at = datetime.now().isoformat()

    def to_dict(self):
        return {
            "chain_id": self.chain_id, "title": self.title,
            "entry_point": self.entry_point, "steps": self.steps,
            "step_details": self.step_details,
            "required_conditions": self.required_conditions,
            "privilege_progression": self.privilege_progression,
            "trust_boundary_crossings": self.trust_boundary_crossings,
            "final_impact": self.final_impact,
            "confidence": self.confidence, "severity": self.severity,
            "individual_severity": self.individual_severity,
            "chain_severity": self.chain_severity,
            "evidence": self.evidence, "attack_narrative": self.attack_narrative,
            "root_cause": self.root_cause, "status": self.status,
            "scoring": self.scoring, "why_escalated": self.why_escalated,
            "created_at": self.created_at,
        }


class ChainDetector:
    """Context-aware attack chain detector using the knowledge graph."""

    def __init__(self, knowledge_graph, trust_analyzer=None, privilege_tracker=None):
        self.kg = knowledge_graph
        self.trust_analyzer = trust_analyzer
        self.privilege_tracker = privilege_tracker
        self.chains = []

    def detect_all_chains(self):
        """Run forward and backward chain detection."""
        console.print("  [cyan]Running context-aware chain detection...[/]")

        # Forward: from each finding, trace what it enables
        self._forward_chain_detection()

        # Backward: from high-value impacts, trace what paths lead there
        self._backward_chain_detection()

        # Deduplicate chains
        self._deduplicate_chains()

        # Score and rank chains
        for chain in self.chains:
            self._build_chain_narrative(chain)

        # Sort by confidence * severity
        sev_score = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        self.chains.sort(
            key=lambda c: sev_score.get(c.severity, 0) * c.confidence,
            reverse=True,
        )

        if self.chains:
            console.print(f"  [bold red]⚡ Detected {len(self.chains)} attack chain(s)[/]")
            self._display_chains()
        else:
            console.print(
                "  [dim]No attack chains detected: findings had no causal links "
                "(ENABLES / LEADS_TO / BYPASSES / ESCALATES / EXPOSES) between them. "
                "This is expected on hardened targets or when few vulnerabilities were found.[/]"
            )

        return self.chains

    def _forward_chain_detection(self):
        """Starting from each node, follow ENABLES/LEADS_TO/BYPASSES edges."""
        for node_id in self.kg.nodes:
            paths = self.kg.get_all_paths(node_id, max_depth=5)
            for path in paths:
                if len(path) >= 2:
                    chain = self._path_to_chain(path, "forward")
                    if chain:
                        self.chains.append(chain)

    def _backward_chain_detection(self):
        """From high-value impacts, trace backwards to find entry points."""
        for impact in IMPACT_TARGETS:
            paths = self.kg.find_paths_to_impact(impact, max_depth=5)
            for path in paths:
                if len(path) >= 2:
                    chain = self._path_to_chain(path, "backward")
                    if chain:
                        self.chains.append(chain)

    def _path_to_chain(self, path_node_ids, direction):
        """Convert a graph path to an AttackChain object."""
        nodes = [self.kg.get_node(nid) for nid in path_node_ids]
        if not all(nodes):
            return None

        chain = AttackChain()
        chain.steps = path_node_ids
        chain.step_details = [n.to_dict() for n in nodes]
        chain.entry_point = path_node_ids[0]

        # Title
        first_title = nodes[0].title[:30] if nodes[0].title else "Unknown"
        last_title = nodes[-1].title[:30] if nodes[-1].title else "Unknown"
        chain.title = f"{first_title} → {last_title}"

        # Determine individual max severity
        sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        max_individual = max(sev_order.get(n.severity, 0) for n in nodes)
        reverse_sev = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}
        chain.individual_severity = reverse_sev.get(max_individual, "info")

        # Collect impacts
        for n in nodes:
            chain.final_impact.extend(n.impact)
            chain.evidence.extend([n.evidence] if n.evidence else [])
        chain.final_impact = list(set(chain.final_impact))

        # Confidence from edges and nodes
        edge_confs = []
        for i in range(len(path_node_ids) - 1):
            for e in self.kg.edges:
                if e.source == path_node_ids[i] and e.target == path_node_ids[i + 1]:
                    edge_confs.append(e.confidence)
                    break
            else:
                edge_confs.append(0.3)
        node_confs = [n.confidence for n in nodes]
        all_confs = edge_confs + node_confs
        chain.confidence = sum(all_confs) / len(all_confs) if all_confs else 0.3

        # Privilege progression
        if self.privilege_tracker:
            chain.privilege_progression = self.privilege_tracker.get_chain_progression(nodes)

        # Trust boundary crossings
        if self.trust_analyzer:
            chain.trust_boundary_crossings = self.trust_analyzer.get_chain_zone_progression(path_node_ids)

        # Calculate chain severity (can be higher than individual)
        chain.severity = self._calculate_chain_severity(chain, nodes)
        chain.chain_severity = chain.severity

        # Explain escalation
        if sev_order.get(chain.severity, 0) > max_individual:
            chain.why_escalated = self._explain_escalation(chain, nodes)

        chain.status = "HYPOTHESIZED"
        return chain

    def _calculate_chain_severity(self, chain, nodes):
        """Evidence-driven chain severity. NOT automatic escalation."""
        sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        max_individual = max(sev_order.get(n.severity, 0) for n in nodes)

        # Start with max individual severity
        chain_score = max_individual

        # Factor 1: Privilege escalation in chain
        priv_levels = {"none": 0, "low": 1, "user": 2, "elevated": 3, "admin": 4, "system": 5}
        if chain.privilege_progression and len(chain.privilege_progression) >= 2:
            start_priv = priv_levels.get(chain.privilege_progression[0], 0)
            end_priv = priv_levels.get(chain.privilege_progression[-1], 0)
            if end_priv > start_priv:
                chain_score += min(2, (end_priv - start_priv) * 0.5)

        # Factor 2: Trust boundary crossing
        if self.trust_analyzer:
            tb_boost = self.trust_analyzer.get_crossing_severity_boost(chain.steps)
            chain_score += tb_boost * 0.3

        # Factor 3: Impact breadth (CIA)
        impacts = set(chain.final_impact)
        if len(impacts) >= 3:
            chain_score += 0.5
        elif len(impacts) >= 2:
            chain_score += 0.25

        # Factor 4: Chain length (longer chains = more complex = potentially more severe)
        if len(nodes) >= 3:
            chain_score += 0.25

        # Factor 5: Evidence quality
        confirmed_steps = sum(1 for n in nodes if n.evidence_state in ("VALIDATED", "CONFIRMED"))
        if confirmed_steps == len(nodes):
            chain_score += 0.5

        # Penalize low confidence
        if chain.confidence < 0.4:
            chain_score -= 0.5

        # Map back to severity
        reverse_sev = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}
        final_score = max(0, min(4, int(round(chain_score))))
        return reverse_sev.get(final_score, "info")

    def _explain_escalation(self, chain, nodes):
        reasons = []
        if chain.privilege_progression:
            reasons.append(f"Privilege escalation from {chain.privilege_progression[0]} to {chain.privilege_progression[-1]}")
        if chain.trust_boundary_crossings:
            unique_zones = list(dict.fromkeys(chain.trust_boundary_crossings))
            if len(unique_zones) > 1:
                reasons.append(f"Trust boundary crossing: {' → '.join(unique_zones)}")
        if len(chain.final_impact) >= 2:
            reasons.append(f"Multiple impact types: {', '.join(chain.final_impact)}")
        if len(nodes) >= 3:
            reasons.append(f"Multi-step attack path ({len(nodes)} steps)")
        reasons.append("Combined chain impact is materially greater than individual findings")
        return "; ".join(reasons)

    def _build_chain_narrative(self, chain):
        """Generate human-readable attack narrative."""
        nodes = [self.kg.get_node(nid) for nid in chain.steps if self.kg.get_node(nid)]
        if not nodes:
            return

        parts = []
        for i, node in enumerate(nodes):
            if i == 0:
                parts.append(f"An attacker identifies {node.title}")
            elif i == len(nodes) - 1:
                parts.append(f"ultimately achieving {node.title}")
            else:
                parts.append(f"then leverages {node.title}")

        chain.attack_narrative = ", ".join(parts) + "."

        if chain.why_escalated:
            chain.attack_narrative += f"\n\nSeverity Escalation: {chain.why_escalated}"

        # Root cause
        categories = [n.category for n in nodes]
        if "authentication" in categories and "authorization" in categories:
            chain.root_cause = "Improper server-side access control enforcement"
        elif "injection" in categories:
            chain.root_cause = "Insufficient input validation and sanitization"
        elif "misconfiguration" in categories:
            chain.root_cause = "Security misconfiguration enabling attack progression"
        else:
            chain.root_cause = "Multiple security weaknesses enabling combined exploitation"

    def _deduplicate_chains(self):
        """Remove duplicate chains (same steps in same order)."""
        seen = set()
        unique = []
        for chain in self.chains:
            key = tuple(chain.steps)
            if key not in seen:
                seen.add(key)
                unique.append(chain)
        self.chains = unique

    def _display_chains(self):
        """Display chains in terminal."""
        table = Table(title="⚡ Attack Chains Detected", show_lines=True, border_style="red")
        table.add_column("ID", style="dim", min_width=12)
        table.add_column("Chain", style="bold", min_width=40)
        table.add_column("Steps", justify="center")
        table.add_column("Severity", justify="center")
        table.add_column("Confidence", justify="center")
        table.add_column("Status", justify="center")

        sev_colors = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "blue", "info": "dim"}
        for chain in self.chains[:15]:
            sev = chain.severity
            conf_pct = f"{chain.confidence * 100:.0f}%"
            table.add_row(
                chain.chain_id, chain.title[:50],
                str(len(chain.steps)),
                f"[{sev_colors.get(sev, 'white')}]{sev.upper()}[/]",
                conf_pct, chain.status,
            )
        console.print(table)
