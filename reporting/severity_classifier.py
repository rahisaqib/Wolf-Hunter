#!/usr/bin/env python3
"""
Wolf Hunter - Severity Classifier
CVSS-based severity scoring and risk calculation.
"""


SEVERITY_RULES = {
    "rce":                  ("critical", 9.8),
    "remote code execution":("critical", 9.8),
    "command injection":    ("critical", 9.5),
    "sql injection":        ("critical", 9.0),
    "sqli confirmed":       ("critical", 9.5),
    "authentication bypass":("critical", 8.5),
    "default credential":   ("critical", 9.5),
    "exposed docker api":   ("critical", 9.8),
    "exposed .env":         ("critical", 8.0),
    "exposed .git":         ("critical", 7.5),
    "ssrf":                 ("high", 7.5),
    "stored xss":           ("high", 7.0),
    "file upload":          ("high", 7.0),
    "directory traversal":  ("high", 7.0),
    "path traversal":       ("critical", 9.0),
    "template injection":   ("critical", 9.5),
    "idor":                 ("high", 7.0),
    "reflected xss":        ("medium", 6.0),
    "dom xss":              ("medium", 5.5),
    "cors misconfiguration":("medium", 5.5),
    "open redirect":        ("medium", 5.0),
    "clickjacking":         ("medium", 4.5),
    "missing hsts":         ("medium", 4.0),
    "missing csp":          ("medium", 4.5),
    "directory listing":    ("medium", 5.0),
    "information disclosure":("low", 3.5),
    "missing header":       ("low", 2.5),
    "cookie flag":          ("low", 2.0),
    "server version":       ("low", 2.0),
}


class SeverityClassifier:
    """Classify and score vulnerabilities."""

    def classify(self, finding):
        """Assign or verify severity based on vulnerability type."""
        title = finding.get("title", "").lower()
        for keyword, (severity, cvss) in SEVERITY_RULES.items():
            if keyword in title:
                if not finding.get("cvss_score"):
                    finding["cvss_score"] = cvss
                return finding
        return finding

    def calculate_cvss(self, finding):
        """Approximate CVSS v3.1 score."""
        severity = finding.get("severity", "info")
        base_scores = {"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 2.5, "info": 0.0}
        return finding.get("cvss_score", 0) or base_scores.get(severity, 0)

    def calculate_risk_score(self, findings):
        """Calculate overall risk score 0-100."""
        weights = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}
        score = sum(weights.get(f.get("severity", "info"), 0) for f in findings)
        return min(100, score)

    def escalate_chain_severity(self, chain):
        """Escalate chain severity."""
        escalation = {"medium": "high", "high": "critical", "critical": "critical", "low": "medium", "info": "low"}
        current = chain.get("combined_severity", "medium")
        chain["combined_severity"] = escalation.get(current, current)
        return chain
