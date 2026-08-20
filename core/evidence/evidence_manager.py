#!/usr/bin/env python3
"""
Wolf Hunter - Evidence Manager
Manages evidence states, collection, and confidence tracking for findings and chains.
"""

from datetime import datetime
from rich.console import Console

console = Console()

# Evidence state hierarchy
EVIDENCE_STATES = [
    "THEORETICAL",         # 0 - purely hypothetical
    "SUSPECTED",           # 1 - indicators suggest it
    "PARTIALLY_VALIDATED", # 2 - some evidence supports it
    "VALIDATED",           # 3 - strong evidence
    "CONFIRMED",           # 4 - fully confirmed with proof
]

STATE_INDEX = {s: i for i, s in enumerate(EVIDENCE_STATES)}


class EvidenceItem:
    """A single piece of evidence."""

    def __init__(self, description, source, confidence=0.5, raw_data=""):
        self.id = f"EV-{datetime.now().strftime('%H%M%S%f')[:10]}"
        self.description = description
        self.source = source           # tool name or module
        self.confidence = confidence
        self.raw_data = raw_data       # raw output from tool
        self.timestamp = datetime.now().isoformat()
        self.state = "SUSPECTED"

    def to_dict(self):
        return {
            "id": self.id, "description": self.description,
            "source": self.source, "confidence": self.confidence,
            "state": self.state, "timestamp": self.timestamp,
        }


class EvidenceManager:
    """Manage evidence for findings and chains."""

    def __init__(self):
        self.evidence_store = {}  # finding_id → list[EvidenceItem]
        self.chain_evidence = {}  # chain_id → list[EvidenceItem]

    def add_evidence(self, finding_id, description, source, confidence=0.5, raw_data=""):
        """Add evidence for a finding."""
        item = EvidenceItem(description, source, confidence, raw_data)
        if finding_id not in self.evidence_store:
            self.evidence_store[finding_id] = []
        self.evidence_store[finding_id].append(item)
        return item

    def add_chain_evidence(self, chain_id, description, source, confidence=0.5):
        """Add evidence for a chain."""
        item = EvidenceItem(description, source, confidence)
        if chain_id not in self.chain_evidence:
            self.chain_evidence[chain_id] = []
        self.chain_evidence[chain_id].append(item)
        return item

    def get_evidence(self, finding_id):
        """Get all evidence for a finding."""
        return self.evidence_store.get(finding_id, [])

    def get_evidence_state(self, finding_id):
        """Determine the overall evidence state for a finding."""
        items = self.evidence_store.get(finding_id, [])
        if not items:
            return "THEORETICAL"

        avg_conf = sum(i.confidence for i in items) / len(items)
        count = len(items)

        if avg_conf >= 0.9 and count >= 2:
            return "CONFIRMED"
        elif avg_conf >= 0.7:
            return "VALIDATED"
        elif avg_conf >= 0.5:
            return "PARTIALLY_VALIDATED"
        elif avg_conf >= 0.3:
            return "SUSPECTED"
        return "THEORETICAL"

    def get_chain_confidence(self, chain_id):
        """Calculate chain confidence from its evidence."""
        items = self.chain_evidence.get(chain_id, [])
        if not items:
            return 0.3
        return sum(i.confidence for i in items) / len(items)

    def merge_evidence(self, finding_id_a, finding_id_b):
        """Merge evidence from two findings (for deduplication)."""
        ev_a = self.evidence_store.get(finding_id_a, [])
        ev_b = self.evidence_store.get(finding_id_b, [])
        combined = ev_a + ev_b
        self.evidence_store[finding_id_a] = combined
        if finding_id_b in self.evidence_store:
            del self.evidence_store[finding_id_b]

    def get_summary(self):
        """Get evidence summary."""
        total_findings = len(self.evidence_store)
        total_items = sum(len(v) for v in self.evidence_store.values())
        total_chains = len(self.chain_evidence)
        return {
            "findings_with_evidence": total_findings,
            "total_evidence_items": total_items,
            "chains_with_evidence": total_chains,
        }
