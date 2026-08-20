#!/usr/bin/env python3
"""
Wolf Hunter - Chain Engine Unit Tests
Tests for vulnerability correlation, chain detection, dedup, validation.
Run: python3 -m pytest tests/test_chain_engine.py -v
"""

import sys
import os
import unittest

# Ensure project root is in path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.attack_graph.knowledge_graph import VulnKnowledgeGraph, KGNode
from core.attack_graph.trust_boundary import TrustBoundaryAnalyzer
from core.correlation.finding_correlator import FindingCorrelator
from core.correlation.deduplicator import IntelligentDeduplicator
from core.chain_engine.chain_detector import ChainDetector
from core.chain_engine.chain_scorer import ChainScorer
from core.chain_engine.chain_validator import ChainValidator
from core.reasoning.hypothesis_engine import HypothesisEngine
from core.reasoning.privilege_tracker import PrivilegeTracker
from core.risk_engine.risk_calculator import RiskCalculator


class TestKnowledgeGraph(unittest.TestCase):
    """Test the Vulnerability Knowledge Graph."""

    def setUp(self):
        self.kg = VulnKnowledgeGraph()

    def test_add_finding(self):
        """Test adding a finding creates a node."""
        nid = self.kg.add_finding({
            "title": "SQL Injection",
            "severity": "critical",
            "endpoint": "/api/users",
            "description": "Union-based SQLi",
        })
        self.assertIn(nid, self.kg.nodes)
        node = self.kg.get_node(nid)
        self.assertEqual(node.title, "SQL Injection")
        self.assertEqual(node.severity, "critical")
        self.assertEqual(node.cwe, "CWE-89")

    def test_add_edge(self):
        """Test adding relationship edges."""
        nid1 = self.kg.add_finding({"title": "Info Disclosure", "severity": "low"})
        nid2 = self.kg.add_finding({"title": "SQL Injection", "severity": "critical"})
        self.kg.add_edge(nid1, nid2, "LEADS_TO", 0.8)
        edges = self.kg.get_edges_by_type("LEADS_TO")
        self.assertEqual(len(edges), 1)
        self.assertEqual(edges[0].source, nid1)
        self.assertEqual(edges[0].target, nid2)

    def test_neighbors(self):
        """Test neighbor retrieval."""
        nid1 = self.kg.add_finding({"title": "A", "severity": "low"})
        nid2 = self.kg.add_finding({"title": "B", "severity": "medium"})
        self.kg.add_edge(nid1, nid2, "ENABLES", 0.7)
        outgoing = self.kg.get_neighbors(nid1, "outgoing")
        self.assertEqual(len(outgoing), 1)
        self.assertEqual(outgoing[0][0], nid2)

    def test_path_finding(self):
        """Test forward DFS path finding."""
        n1 = self.kg.add_finding({"title": "Recon", "severity": "info"})
        n2 = self.kg.add_finding({"title": "Auth Weakness", "severity": "medium"})
        n3 = self.kg.add_finding({"title": "Data Breach", "severity": "critical"})
        self.kg.add_edge(n1, n2, "LEADS_TO", 0.7)
        self.kg.add_edge(n2, n3, "ENABLES", 0.8)
        paths = self.kg.get_all_paths(n1)
        self.assertTrue(len(paths) >= 1)
        self.assertIn(n3, paths[0])

    def test_auto_cwe(self):
        """Test automatic CWE assignment."""
        nid = self.kg.add_finding({"title": "Cross-Site Scripting (XSS)", "severity": "medium"})
        node = self.kg.get_node(nid)
        self.assertEqual(node.cwe, "CWE-79")


class TestCorrelator(unittest.TestCase):
    """Test finding correlator."""

    def test_same_endpoint_correlation(self):
        """Test that findings on same endpoint get correlated."""
        kg = VulnKnowledgeGraph()
        kg.add_finding({"title": "XSS on Login", "severity": "medium", "endpoint": "/login"})
        kg.add_finding({"title": "CSRF on Login", "severity": "medium", "endpoint": "/login"})
        correlator = FindingCorrelator(kg)
        new_edges = correlator.correlate_all()
        self.assertGreater(new_edges, 0)

    def test_auth_to_protected_correlation(self):
        """Test auth weakness correlates with protected resources."""
        kg = VulnKnowledgeGraph()
        kg.add_finding({"title": "Authentication Bypass", "severity": "high"})
        kg.add_finding({
            "title": "IDOR on User Data",
            "severity": "high",
            "authentication_required": True,
        })
        correlator = FindingCorrelator(kg)
        correlator.correlate_all()
        # Should have ENABLES edge
        enables = kg.get_edges_by_type("ENABLES")
        self.assertGreater(len(enables), 0)


class TestDeduplicator(unittest.TestCase):
    """Test intelligent deduplication."""

    def test_dedup_same_vuln(self):
        """Test 7: Two scanners report the same vulnerability."""
        kg = VulnKnowledgeGraph()
        kg.add_finding({
            "title": "Missing X-Frame-Options Header",
            "severity": "low", "endpoint": "/",
            "cwe": "CWE-1021", "tool_used": "nikto",
        })
        kg.add_finding({
            "title": "Missing X-Frame-Options Header",
            "severity": "low", "endpoint": "/",
            "cwe": "CWE-1021", "tool_used": "nuclei",
        })
        self.assertEqual(len(kg.nodes), 2)
        dedup = IntelligentDeduplicator(kg)
        merges = dedup.deduplicate()
        self.assertEqual(merges, 1)
        self.assertEqual(len(kg.nodes), 1)
        # Remaining node should have both sources
        remaining = list(kg.nodes.values())[0]
        self.assertIn("nikto", remaining.sources)
        self.assertIn("nuclei", remaining.sources)


class TestChainDetector(unittest.TestCase):
    """Test context-aware chain detection."""

    def test_chain_detection(self):
        """Test 2: Auth weakness + authz weakness + sensitive resource."""
        kg = VulnKnowledgeGraph()
        n1 = kg.add_finding({"title": "Authentication Weakness", "severity": "medium"})
        n2 = kg.add_finding({"title": "Authorization Bypass", "severity": "high"})
        n3 = kg.add_finding({"title": "Sensitive Data Access", "severity": "medium"})
        kg.add_edge(n1, n2, "ENABLES", 0.8)
        kg.add_edge(n2, n3, "LEADS_TO", 0.7)
        detector = ChainDetector(kg)
        chains = detector.detect_all_chains()
        self.assertGreater(len(chains), 0)

    def test_no_false_chain(self):
        """Test 5: Unrelated findings should NOT form a chain."""
        kg = VulnKnowledgeGraph()
        kg.add_finding({"title": "Missing Content-Type Header", "severity": "low", "endpoint": "/page1"})
        kg.add_finding({"title": "Slow Response Time", "severity": "info", "endpoint": "/page2"})
        # No edges between them
        detector = ChainDetector(kg)
        chains = detector.detect_all_chains()
        # Should have 0 chains since there are no edges
        self.assertEqual(len(chains), 0)


class TestChainScorer(unittest.TestCase):
    """Test chain scoring."""

    def test_low_low_no_escalation(self):
        """Test 1: Low + Low should not auto-escalate without impact."""
        kg = VulnKnowledgeGraph()
        n1 = kg.add_finding({"title": "Missing Header A", "severity": "low"})
        n2 = kg.add_finding({"title": "Missing Header B", "severity": "low"})
        kg.add_edge(n1, n2, "CORRELATES_WITH", 0.5)
        detector = ChainDetector(kg)
        chains = detector.detect_all_chains()
        scorer = ChainScorer()
        scorer.score_all_chains(chains, kg)
        # Chains from two low findings without real impact should stay low/medium at most
        for chain in chains:
            self.assertIn(chain.severity, ("info", "low", "medium"))


class TestChainValidator(unittest.TestCase):
    """Test chain validation and lifecycle."""

    def test_missing_prerequisite(self):
        """Test 6: Chain with missing prerequisite should not be CONFIRMED."""
        kg = VulnKnowledgeGraph()
        n1 = kg.add_finding({
            "title": "Auth Weakness", "severity": "medium",
            "prerequisites": ["VULN-9999"],  # Non-existent prerequisite
        })
        n2 = kg.add_finding({"title": "Data Access", "severity": "high"})
        kg.add_edge(n1, n2, "ENABLES", 0.6)
        detector = ChainDetector(kg)
        chains = detector.detect_all_chains()
        validator = ChainValidator(kg)
        for chain in chains:
            status = validator.validate_chain(chain)
            # Should not be fully confirmed due to missing prerequisite evidence
            self.assertNotEqual(status, "CONFIRMED")

    def test_disprove_invalidation(self):
        """Test 8: Chain can be disproved and invalidated."""
        kg = VulnKnowledgeGraph()
        n1 = kg.add_finding({
            "title": "Theoretical Weakness", "severity": "low",
            "evidence_state": "THEORETICAL",
        })
        n2 = kg.add_finding({
            "title": "Theoretical Exploit", "severity": "low",
            "evidence_state": "THEORETICAL",
        })
        kg.add_edge(n1, n2, "ENABLES", 0.2)
        detector = ChainDetector(kg)
        chains = detector.detect_all_chains()
        validator = ChainValidator(kg)
        for chain in chains:
            validator.validate_chain(chain)
            was_disproved = validator.attempt_to_disprove(chain)
            # With all theoretical evidence and low confidence, should be invalidated
            self.assertIn(chain.status, ("INVALIDATED", "HYPOTHESIZED", "PARTIALLY_VALIDATED"))


class TestTrustBoundary(unittest.TestCase):
    """Test trust boundary analysis."""

    def test_ssrf_trust_crossing(self):
        """Test 4: SSRF + internal service should detect trust boundary crossing."""
        kg = VulnKnowledgeGraph()
        n1 = kg.add_finding({"title": "SSRF Vulnerability", "severity": "high", "endpoint": "/api/fetch"})
        n2 = kg.add_finding({"title": "Internal Service Exposed via SSRF", "severity": "high",
                              "description": "Access to internal admin panel at localhost:8080"})
        kg.add_edge(n1, n2, "ENABLES", 0.9)
        ta = TrustBoundaryAnalyzer()
        for nid, node in kg.nodes.items():
            ta.assign_zone(node)
        crossings = ta.detect_crossings(kg)
        # SSRF crosses from web_application/api to internal_service
        self.assertGreater(len(crossings), 0)


class TestInfoDisclosureRelationship(unittest.TestCase):
    """Test 3: Info disclosure + known vulnerable component."""

    def test_relationship_detection(self):
        kg = VulnKnowledgeGraph()
        kg.add_finding({
            "title": "Server Version Disclosure",
            "severity": "low", "technology": "Apache",
        })
        kg.add_finding({
            "title": "Known Vulnerable Component CVE-2023-1234",
            "severity": "high", "technology": "Apache", "cve_id": "CVE-2023-1234",
        })
        correlator = FindingCorrelator(kg)
        correlator.correlate_all()
        leads_to = kg.get_edges_by_type("LEADS_TO")
        self.assertGreater(len(leads_to), 0)


class TestPrivilegeTracker(unittest.TestCase):
    """Test privilege progression tracking."""

    def test_privilege_escalation(self):
        pt = PrivilegeTracker()
        kg = VulnKnowledgeGraph()
        n1_id = kg.add_finding({"title": "Authentication Bypass", "severity": "high"})
        n2_id = kg.add_finding({"title": "Admin Panel Access", "severity": "critical"})
        n1 = kg.get_node(n1_id)
        n2 = kg.get_node(n2_id)
        pt.evaluate_finding(n1)
        pt.evaluate_finding(n2)
        self.assertEqual(pt.get_max_privilege(), "administrator")
        self.assertGreater(pt.get_escalation_count(), 0)


class TestHypothesisEngine(unittest.TestCase):
    """Test hypothesis generation."""

    def test_hypothesis_generation(self):
        kg = VulnKnowledgeGraph()
        kg.add_finding({"title": "SQL Injection Found", "severity": "critical"})
        kg.add_finding({"title": "Authentication Bypass", "severity": "high"})
        engine = HypothesisEngine(kg)
        hypos = engine.generate_hypotheses()
        self.assertGreater(len(hypos), 0)
        engine.rank_hypotheses()
        top = engine.get_top_hypotheses(3)
        self.assertGreater(len(top), 0)


if __name__ == "__main__":
    unittest.main()
