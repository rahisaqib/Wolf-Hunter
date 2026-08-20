#!/usr/bin/env python3
"""
Wolf Hunter - Intelligent Deduplicator
Merges findings from multiple scanners into canonical findings with multiple evidence sources.
"""

from rich.console import Console

console = Console()


class IntelligentDeduplicator:
    """Multi-source deduplication with confidence boosting."""

    def __init__(self, knowledge_graph):
        self.kg = knowledge_graph

    def deduplicate(self):
        """Merge duplicate findings. Returns count of merges."""
        merges = 0
        node_ids = list(self.kg.nodes.keys())
        merged_ids = set()

        for i in range(len(node_ids)):
            if node_ids[i] in merged_ids:
                continue
            for j in range(i + 1, len(node_ids)):
                if node_ids[j] in merged_ids:
                    continue
                node_a = self.kg.nodes[node_ids[i]]
                node_b = self.kg.nodes[node_ids[j]]
                similarity = self._calculate_similarity(node_a, node_b)
                if similarity >= 0.8:
                    self._merge_nodes(node_a, node_b)
                    merged_ids.add(node_ids[j])
                    merges += 1

        # Remove merged nodes
        for mid in merged_ids:
            del self.kg.nodes[mid]
            # Update edges
            self.kg.edges = [e for e in self.kg.edges
                              if e.source != mid and e.target != mid]

        if merges:
            console.print(f"  [green]✓ Deduplicated {merges} duplicate finding(s)[/]")
        return merges

    def _calculate_similarity(self, a, b):
        """Calculate similarity score between two nodes (0.0 - 1.0)."""
        score = 0.0
        checks = 0

        # Title similarity (fuzzy)
        if a.title and b.title:
            checks += 1
            title_a = set(a.title.lower().split())
            title_b = set(b.title.lower().split())
            if title_a and title_b:
                intersection = title_a & title_b
                union = title_a | title_b
                score += len(intersection) / len(union) if union else 0

        # Same endpoint
        if a.endpoint and b.endpoint:
            checks += 1
            if a.endpoint == b.endpoint:
                score += 1.0

        # Same CWE
        if a.cwe and b.cwe:
            checks += 1
            if a.cwe == b.cwe:
                score += 1.0

        # Same severity
        if a.severity == b.severity:
            checks += 1
            score += 0.5

        # Same category
        if a.category and b.category:
            checks += 1
            if a.category == b.category:
                score += 0.8

        # Same CVE
        if a.cve_id and b.cve_id:
            checks += 1
            if a.cve_id == b.cve_id:
                score += 1.0

        return score / max(checks, 1)

    def _merge_nodes(self, primary, secondary):
        """Merge secondary into primary, keeping the best data."""
        # Merge sources
        for src in secondary.sources:
            if src not in primary.sources:
                primary.sources.append(src)

        # Boost confidence when multiple tools agree
        primary.confidence = min(1.0, primary.confidence + 0.1 * len(primary.sources))

        # Keep the higher CVSS
        if secondary.cvss_score > primary.cvss_score:
            primary.cvss_score = secondary.cvss_score

        # Keep the higher severity
        sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        if sev_order.get(secondary.severity, 0) > sev_order.get(primary.severity, 0):
            primary.severity = secondary.severity

        # Merge evidence
        if secondary.evidence and secondary.evidence not in primary.evidence:
            primary.evidence = f"{primary.evidence}\n---\n[Source: {secondary.tool_used}]\n{secondary.evidence}"

        # Keep CVE if primary doesn't have one
        if not primary.cve_id and secondary.cve_id:
            primary.cve_id = secondary.cve_id

        # Keep CWE if primary doesn't have one
        if not primary.cwe and secondary.cwe:
            primary.cwe = secondary.cwe

        # Merge enables
        for e in secondary.enables:
            if e not in primary.enables:
                primary.enables.append(e)

        # Update evidence state
        if secondary.evidence_state == "CONFIRMED" or primary.evidence_state == "CONFIRMED":
            primary.evidence_state = "CONFIRMED"
        elif secondary.evidence_state == "VALIDATED" or primary.evidence_state == "VALIDATED":
            primary.evidence_state = "VALIDATED"
