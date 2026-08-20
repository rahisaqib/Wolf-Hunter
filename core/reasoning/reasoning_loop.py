#!/usr/bin/env python3
"""
Wolf Hunter - Reasoning Loop Controller
The continuous reasoning cycle that connects all engine components.
"""

from datetime import datetime
from rich.console import Console
from rich.panel import Panel

console = Console()


class ReasoningLoop:
    """
    Continuous reasoning cycle:
    normalize → correlate → detect chains → hypothesize → score → validate → report
    """

    def __init__(self, knowledge_graph, correlator, deduplicator,
                 chain_detector, chain_scorer, chain_validator,
                 hypothesis_engine, privilege_tracker, trust_analyzer):
        self.kg = knowledge_graph
        self.correlator = correlator
        self.deduplicator = deduplicator
        self.chain_detector = chain_detector
        self.chain_scorer = chain_scorer
        self.chain_validator = chain_validator
        self.hypothesis_engine = hypothesis_engine
        self.privilege_tracker = privilege_tracker
        self.trust_analyzer = trust_analyzer
        self.iteration = 0
        self.memory = {
            "tested_hypotheses": set(),
            "invalidated_chains": [],
            "confirmed_chains": [],
            "privilege_states": [],
            "trust_crossings": [],
        }

    def ingest_findings(self, findings):
        """Add new findings to the knowledge graph."""
        for f in findings:
            self.kg.add_finding(f)

    def run_cycle(self):
        """Execute one full reasoning cycle. Returns analysis results."""
        self.iteration += 1
        console.print(Panel(
            f"[bold cyan]Reasoning Cycle #{self.iteration}[/]",
            border_style="cyan",
        ))

        results = {
            "iteration": self.iteration,
            "timestamp": datetime.now().isoformat(),
        }

        # ── Step 1: Deduplicate ──
        console.print("  [bold cyan]  → Step 1: Deduplicating findings...[/]")
        merge_count = self.deduplicator.deduplicate()
        results["dedup_merges"] = merge_count

        # ── Step 2: Correlate ──
        console.print("  [bold cyan]  → Step 2: Correlating findings...[/]")
        new_edges = self.correlator.correlate_all()
        results["new_edges"] = new_edges

        # ── Step 3: Trust Boundary Analysis ──
        console.print("  [bold cyan]  → Step 3: Analyzing trust boundaries...[/]")
        crossings = self.trust_analyzer.detect_crossings(self.kg)
        results["trust_crossings"] = len(crossings)
        self.memory["trust_crossings"] = crossings

        # ── Step 4: Privilege Tracking ──
        console.print("  [bold cyan]  → Step 4: Tracking privilege progression...[/]")
        for node_id, node in self.kg.nodes.items():
            self.privilege_tracker.evaluate_finding(node)
        results["max_privilege"] = self.privilege_tracker.get_max_privilege()
        results["privilege_escalations"] = self.privilege_tracker.get_escalation_count()

        # ── Step 5: Chain Detection ──
        console.print("  [bold cyan]  → Step 5: Detecting attack chains...[/]")
        chains = self.chain_detector.detect_all_chains()
        results["chains_detected"] = len(chains)

        # ── Step 6: Chain Scoring ──
        console.print("  [bold cyan]  → Step 6: Scoring chains...[/]")
        self.chain_scorer.score_all_chains(chains, self.kg)

        # ── Step 7: Chain Validation ──
        console.print("  [bold cyan]  → Step 7: Validating chains...[/]")
        confirmed, invalidated = self.chain_validator.validate_all_chains(chains)
        results["chains_confirmed"] = confirmed
        results["chains_invalidated"] = invalidated

        # ── Step 8: Attempt to Disprove ──
        console.print("  [bold cyan]  → Step 8: Attempting to disprove chains...[/]")
        for chain in chains:
            if chain.status not in ("INVALIDATED",):
                self.chain_validator.attempt_to_disprove(chain)

        # ── Step 9: Generate Hypotheses ──
        console.print("  [bold cyan]  → Step 9: Generating attack hypotheses...[/]")
        hypotheses = self.hypothesis_engine.generate_hypotheses()
        self.hypothesis_engine.rank_hypotheses()
        results["hypotheses_generated"] = len(hypotheses)

        # ── Step 10: Store confirmed/invalidated chains ──
        console.print("  [bold cyan]  → Step 10: Recording confirmed/invalidated chains...[/]")
        for chain in chains:
            if chain.status in ("CONFIRMED", "VALIDATED"):
                chain.status = "REPORTED"
                self.memory["confirmed_chains"].append(chain)
            elif chain.status == "INVALIDATED":
                self.memory["invalidated_chains"].append(chain)

        # ── Summary ──
        graph_stats = self.kg.get_statistics()
        results["graph_nodes"] = graph_stats["total_nodes"]
        results["graph_edges"] = graph_stats["total_edges"]

        active_chains = [c for c in chains if c.status not in ("INVALIDATED",)]
        results["active_chains"] = len(active_chains)
        results["all_chains"] = chains
        results["hypotheses"] = hypotheses

        self._display_summary(results)
        return results

    def _display_summary(self, results):
        """Display reasoning cycle summary."""
        console.print(Panel(
            f"  [bold]Graph:[/] {results['graph_nodes']} nodes, {results['graph_edges']} edges\n"
            f"  [bold]Chains:[/] {results['chains_detected']} detected, "
            f"{results['chains_confirmed']} confirmed, {results['chains_invalidated']} invalidated\n"
            f"  [bold]Trust Crossings:[/] {results['trust_crossings']}\n"
            f"  [bold]Max Privilege:[/] {results['max_privilege']}\n"
            f"  [bold]Hypotheses:[/] {results['hypotheses_generated']}",
            title=f"[bold green]Reasoning Cycle #{self.iteration} Summary[/]",
            border_style="green",
        ))

    def get_final_results(self):
        """Get final analysis results after all cycles."""
        all_confirmed = self.memory["confirmed_chains"]
        all_invalidated = self.memory["invalidated_chains"]

        return {
            "confirmed_chains": [c.to_dict() for c in all_confirmed],
            "invalidated_chains": [c.to_dict() for c in all_invalidated],
            "privilege_summary": self.privilege_tracker.get_summary(),
            "trust_summary": self.trust_analyzer.get_summary(),
            "hypothesis_summary": self.hypothesis_engine.get_summary(),
            "graph_statistics": self.kg.get_statistics(),
            "knowledge_graph": self.kg.to_dict(),
        }
