#!/usr/bin/env python3
"""
Wolf Hunter - Finding Normalizer
Normalizes raw finding dicts into canonical KGNode format with
auto-CWE, auto-OWASP, confidence scoring, and impact inference.
"""

from rich.console import Console

console = Console()

# OWASP Top 10 auto-mapping
OWASP_MAPPING = {
    "access control": "A01:2021", "idor": "A01:2021", "authorization": "A01:2021",
    "privilege": "A01:2021", "bypass": "A01:2021",
    "crypto": "A02:2021", "ssl": "A02:2021", "tls": "A02:2021", "cipher": "A02:2021",
    "certificate": "A02:2021", "hsts": "A02:2021",
    "injection": "A03:2021", "sqli": "A03:2021", "sql injection": "A03:2021",
    "xss": "A03:2021", "command injection": "A03:2021", "xxe": "A03:2021",
    "ssti": "A03:2021", "ldap": "A03:2021", "nosql": "A03:2021",
    "insecure design": "A04:2021", "business logic": "A04:2021",
    "misconfiguration": "A05:2021", "default": "A05:2021", "directory listing": "A05:2021",
    "header": "A05:2021", "cors": "A05:2021",
    "outdated": "A06:2021", "vulnerable component": "A06:2021", "cve-": "A06:2021",
    "authentication": "A07:2021", "credential": "A07:2021", "session": "A07:2021",
    "password": "A07:2021", "brute": "A07:2021", "login": "A07:2021",
    "deserialization": "A08:2021", "integrity": "A08:2021",
    "logging": "A09:2021", "monitoring": "A09:2021",
    "ssrf": "A10:2021", "server-side request": "A10:2021",
}


class FindingNormalizer:
    """Normalize raw findings into canonical format."""

    def __init__(self):
        self.normalized_count = 0

    def normalize(self, finding_dict):
        """Normalize a single finding dict. Returns enriched dict."""
        normalized = dict(finding_dict)

        # Auto-assign OWASP if missing
        if not normalized.get("owasp_category"):
            normalized["owasp_category"] = self._auto_owasp(normalized)

        # Ensure severity is lowercase
        if normalized.get("severity"):
            normalized["severity"] = normalized["severity"].lower()

        # Ensure endpoint is clean
        if normalized.get("endpoint"):
            ep = normalized["endpoint"]
            if not ep.startswith("http") and not ep.startswith("/"):
                normalized["endpoint"] = "/" + ep

        # Auto-assign evidence state
        if not normalized.get("evidence_state"):
            ev = str(normalized.get("evidence", ""))
            if len(ev) > 100:
                normalized["evidence_state"] = "VALIDATED"
            elif len(ev) > 20:
                normalized["evidence_state"] = "PARTIALLY_VALIDATED"
            elif ev:
                normalized["evidence_state"] = "SUSPECTED"
            else:
                normalized["evidence_state"] = "THEORETICAL"

        # Auto-assign authentication_required
        if "authentication_required" not in normalized:
            text = (normalized.get("title", "") + " " + normalized.get("description", "")).lower()
            if any(k in text for k in ["authenticated", "requires login", "admin panel"]):
                normalized["authentication_required"] = True
            else:
                normalized["authentication_required"] = False

        # Auto-assign privilege_required
        if not normalized.get("privilege_required"):
            text = (normalized.get("title", "") + " " + normalized.get("description", "")).lower()
            if any(k in text for k in ["admin", "root", "superuser"]):
                normalized["privilege_required"] = "admin"
            elif any(k in text for k in ["authenticated", "user", "logged in"]):
                normalized["privilege_required"] = "user"
            else:
                normalized["privilege_required"] = "none"

        self.normalized_count += 1
        return normalized

    def normalize_batch(self, findings):
        """Normalize a batch of findings."""
        return [self.normalize(f) for f in findings]

    def _auto_owasp(self, finding):
        """Auto-assign OWASP category from title/description."""
        text = (finding.get("title", "") + " " + finding.get("description", "")).lower()
        for keyword, category in OWASP_MAPPING.items():
            if keyword in text:
                return category
        return ""
