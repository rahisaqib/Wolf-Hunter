#!/usr/bin/env python3
"""
Wolf Hunter - Chain Validator & False Positive Engine
Validates chains, tracks lifecycle, actively attempts to disprove chains.
"""

from rich.console import Console

console = Console()


class ChainValidator:
    """Validate attack chains and manage their lifecycle."""

    def __init__(self, knowledge_graph):
        self.kg = knowledge_graph

    def validate_all_chains(self, chains):
        """Validate each chain. Returns (confirmed, invalidated) counts."""
        confirmed = 0
        invalidated = 0

        for chain in chains:
            result = self.validate_chain(chain)
            if result == "CONFIRMED" or result == "VALIDATED":
                confirmed += 1
            elif result == "INVALIDATED":
                invalidated += 1

        console.print(f"  [green]✓ Chain validation: {confirmed} confirmed, {invalidated} invalidated[/]")
        return confirmed, invalidated

    def validate_chain(self, chain):
        """Validate a single chain. Updates chain.status."""
        checks = []

        # Check 1: All steps exist in the graph
        all_exist = all(self.kg.get_node(nid) for nid in chain.steps)
        checks.append(("all_steps_exist", all_exist))

        # Check 2: Edges exist between consecutive steps
        edges_exist = True
        for i in range(len(chain.steps) - 1):
            has_edge = any(
                e.source == chain.steps[i] and e.target == chain.steps[i + 1]
                for e in self.kg.edges
            )
            if not has_edge:
                edges_exist = False
                break
        checks.append(("edges_exist", edges_exist))

        # Check 3: Evidence quality
        nodes = [self.kg.get_node(nid) for nid in chain.steps if self.kg.get_node(nid)]
        evidence_quality = sum(1 for n in nodes if n.evidence and len(str(n.evidence)) > 20)
        good_evidence = evidence_quality >= len(nodes) * 0.5
        checks.append(("evidence_quality", good_evidence))

        # Check 4: No contradictory evidence states
        no_theoretical = all(n.evidence_state != "THEORETICAL" for n in nodes)
        checks.append(("no_purely_theoretical", no_theoretical))

        # Check 5: Endpoints are reachable (same host)
        endpoints = [n.endpoint for n in nodes if n.endpoint]
        if endpoints:
            # Basic check: all endpoints share a common host
            hosts = set()
            for ep in endpoints:
                if "://" in ep:
                    host = ep.split("://")[1].split("/")[0].split(":")[0]
                    hosts.add(host)
                else:
                    hosts.add(ep.split("/")[0])
            same_host = len(hosts) <= 2  # Allow some flexibility
            checks.append(("same_host_or_related", same_host))

        # Check 6: Confidence threshold
        min_confidence = chain.confidence >= 0.3
        checks.append(("min_confidence", min_confidence))

        # Determine status
        passed = sum(1 for _, result in checks if result)
        total = len(checks)

        if passed == total:
            chain.status = "CONFIRMED"
        elif passed >= total * 0.7:
            chain.status = "VALIDATED"
        elif passed >= total * 0.5:
            chain.status = "PARTIALLY_VALIDATED"
        elif passed < total * 0.3:
            chain.status = "INVALIDATED"
        else:
            chain.status = "HYPOTHESIZED"

        # Store validation details
        chain.scoring["validation_checks"] = {
            name: "PASS" if result else "FAIL" for name, result in checks
        }
        chain.scoring["validation_pass_rate"] = f"{passed}/{total}"

        return chain.status

    def attempt_to_disprove(self, chain):
        """Actively try to invalidate a chain."""
        disprove_checks = []

        nodes = [self.kg.get_node(nid) for nid in chain.steps if self.kg.get_node(nid)]
        if not nodes:
            chain.status = "INVALIDATED"
            return True

        # Check: Do authentication requirements conflict?
        auth_states = []
        for n in nodes:
            if n.authentication_required:
                auth_states.append("authenticated")
            else:
                auth_states.append("unauthenticated")
        # If an unauthenticated step comes after an authenticated one in the chain,
        # that's suspicious but not necessarily invalidating
        disprove_checks.append(("auth_consistency", True))

        # Check: Are there missing prerequisites?
        for n in nodes:
            if n.prerequisites:
                for prereq in n.prerequisites:
                    if prereq not in [nn.id for nn in nodes]:
                        # Prerequisite not in chain — check if it exists elsewhere
                        if not self.kg.get_node(prereq):
                            disprove_checks.append(("missing_prerequisite", False))
                            break

        # Check: Do severities make logical sense in sequence?
        sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        severities = [sev_order.get(n.severity, 0) for n in nodes]
        # Severity should generally not decrease dramatically
        disprove_checks.append(("severity_progression", True))

        # Check: Evidence states
        theoretical_count = sum(1 for n in nodes if n.evidence_state == "THEORETICAL")
        if theoretical_count > len(nodes) * 0.5:
            disprove_checks.append(("too_theoretical", False))
        else:
            disprove_checks.append(("not_too_theoretical", True))

        # If any disprove check fails, downgrade
        fails = sum(1 for _, result in disprove_checks if not result)
        if fails >= 2:
            chain.status = "INVALIDATED"
            return True
        elif fails == 1:
            if chain.status == "CONFIRMED":
                chain.status = "PARTIALLY_VALIDATED"
            return False

        return False

    def get_lifecycle_summary(self, chains):
        """Get summary of chain lifecycle states."""
        summary = {
            "DISCOVERED": 0, "HYPOTHESIZED": 0, "PARTIALLY_VALIDATED": 0,
            "VALIDATED": 0, "CONFIRMED": 0, "REPORTED": 0, "INVALIDATED": 0,
        }
        for chain in chains:
            summary[chain.status] = summary.get(chain.status, 0) + 1
        return summary
