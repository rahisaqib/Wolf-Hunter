#!/usr/bin/env python3
"""
Wolf Hunter - Next Test Selector
Intelligent test prioritization: ranks candidate tests by value and relevance.
Avoids blind execution — chooses the highest-value safe validation step.
"""

from rich.console import Console
from rich.table import Table

console = Console()

# Available test actions mapped to categories and risk levels
TEST_CATALOG = [
    # (test_id, name, category_trigger, risk_level, description)
    ("TEST-IDOR",    "IDOR / BOLA Testing",          "authorization",       "LOW-RISK ACTIVE",     "Test for insecure direct object references"),
    ("TEST-PRIVESC", "Privilege Escalation",          "authentication",      "LOW-RISK ACTIVE",     "Test for vertical/horizontal privilege escalation"),
    ("TEST-HORIZ",   "Horizontal Access Abuse",       "authorization",       "LOW-RISK ACTIVE",     "Test accessing other users' resources"),
    ("TEST-VERT",    "Vertical Privilege Abuse",       "authorization",       "CONTROLLED VALIDATION","Test accessing higher-privilege functions"),
    ("TEST-APIAUTH", "API Authorization Consistency",  "authorization",       "LOW-RISK ACTIVE",     "Test API endpoints for authorization gaps"),
    ("TEST-SSRF-INT","Internal SSRF Targets",          "ssrf",               "CONTROLLED VALIDATION","Probe internal services via SSRF"),
    ("TEST-SQLI-EX", "SQL Injection Expansion",        "injection",          "LOW-RISK ACTIVE",     "Expand SQLi testing to related parameters"),
    ("TEST-CRED",    "Credential Discovery",           "authentication",      "LOW-RISK ACTIVE",     "Search for leaked credentials in responses"),
    ("TEST-UPLOAD",  "Upload Bypass for RCE",          "file_upload",        "CONTROLLED VALIDATION","Test file upload with executable payloads"),
    ("TEST-ADMIN",   "Admin Panel Access",             "misconfiguration",    "PASSIVE",             "Check for exposed admin interfaces"),
    ("TEST-SESSION", "Session Security Testing",       "authentication",      "LOW-RISK ACTIVE",     "Test session fixation, predictability"),
    ("TEST-DESER",   "Deserialization Testing",         "deserialization",    "CONTROLLED VALIDATION","Test for insecure deserialization"),
    ("TEST-CVE",     "Known CVE Validation",           "vulnerable_component","CONTROLLED VALIDATION","Validate known CVE exploitability"),
    ("TEST-CLOUD",   "Cloud Metadata Access",          "ssrf",               "CONTROLLED VALIDATION","Attempt cloud metadata access via SSRF"),
    ("TEST-INFO",    "Extended Info Gathering",        "information_disclosure","PASSIVE",            "Deep enumeration of disclosed information"),
    ("TEST-CORS",    "CORS Exploitation",              "misconfiguration",    "LOW-RISK ACTIVE",     "Test CORS for credential-bearing requests"),
]

# Risk level hierarchy
RISK_LEVELS = {
    "PASSIVE": 0,
    "LOW-RISK ACTIVE": 1,
    "CONTROLLED VALIDATION": 2,
    "DESTRUCTIVE": 3,
}


class NextTestSelector:
    """Select the highest-value safe test based on current findings."""

    def __init__(self, knowledge_graph, config=None):
        self.kg = knowledge_graph
        self.config = config or {}
        self.executed_tests = set()
        self.max_risk_level = RISK_LEVELS.get(
            self.config.get("max_test_risk", "CONTROLLED VALIDATION"), 2
        )

    def select_next_tests(self, max_count=5):
        """Select the top N tests to run next. Returns sorted candidate list."""
        candidates = []

        # Get current finding categories
        categories = set()
        for node in self.kg.nodes.values():
            categories.add(node.category)

        # Score each test
        for test_id, name, trigger_cat, risk_level, description in TEST_CATALOG:
            if test_id in self.executed_tests:
                continue

            risk_val = RISK_LEVELS.get(risk_level, 3)
            if risk_val > self.max_risk_level:
                continue

            score = self._score_test(test_id, trigger_cat, risk_level, categories)
            if score > 0:
                candidates.append({
                    "test_id": test_id,
                    "name": name,
                    "trigger": trigger_cat,
                    "risk_level": risk_level,
                    "description": description,
                    "score": score,
                })

        # Sort by score descending
        candidates.sort(key=lambda c: c["score"], reverse=True)
        return candidates[:max_count]

    def _score_test(self, test_id, trigger_cat, risk_level, active_categories):
        """Score a test candidate."""
        score = 0.0

        # Relevance: does the trigger category match current findings?
        if trigger_cat in active_categories:
            score += 10.0

        # Check related categories
        related = {
            "authentication": ["authorization", "injection"],
            "authorization": ["authentication", "injection"],
            "injection": ["authentication", "information_disclosure"],
            "ssrf": ["misconfiguration", "information_disclosure"],
            "file_upload": ["injection"],
            "misconfiguration": ["information_disclosure", "vulnerable_component"],
        }
        for rel in related.get(trigger_cat, []):
            if rel in active_categories:
                score += 3.0

        # Probability: based on evidence in graph
        trigger_nodes = [n for n in self.kg.nodes.values() if n.category == trigger_cat]
        if trigger_nodes:
            avg_conf = sum(n.confidence for n in trigger_nodes) / len(trigger_nodes)
            score += avg_conf * 5

        # Potential impact: high-value tests get bonus
        high_impact_tests = {"TEST-PRIVESC", "TEST-SQLI-EX", "TEST-UPLOAD", "TEST-CVE", "TEST-CLOUD"}
        if test_id in high_impact_tests:
            score += 3.0

        # Chain potential: if the test could extend existing chains
        for node in self.kg.nodes.values():
            if trigger_cat in node.enables:
                score += 2.0
                break

        # Penalty for redundancy
        similar_executed = sum(1 for eid in self.executed_tests if trigger_cat in eid.lower())
        score -= similar_executed * 2.0

        # Penalty for high risk
        risk_penalty = RISK_LEVELS.get(risk_level, 0) * 0.5
        score -= risk_penalty

        return max(0, score)

    def mark_executed(self, test_id):
        """Mark a test as executed."""
        self.executed_tests.add(test_id)

    def display_candidates(self, candidates):
        """Display test candidates in terminal."""
        if not candidates:
            console.print("  [dim]No high-value tests identified.[/]")
            return

        table = Table(title="🎯 Recommended Next Tests", show_lines=True, border_style="cyan")
        table.add_column("ID", style="dim", min_width=12)
        table.add_column("Test", style="bold", min_width=30)
        table.add_column("Risk", justify="center")
        table.add_column("Score", justify="center")
        table.add_column("Description", min_width=40)

        risk_colors = {"PASSIVE": "green", "LOW-RISK ACTIVE": "yellow", "CONTROLLED VALIDATION": "red"}
        for c in candidates:
            color = risk_colors.get(c["risk_level"], "white")
            table.add_row(
                c["test_id"], c["name"],
                f"[{color}]{c['risk_level']}[/]",
                f"{c['score']:.1f}",
                c["description"],
            )
        console.print(table)
