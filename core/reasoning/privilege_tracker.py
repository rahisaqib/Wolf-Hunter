#!/usr/bin/env python3
"""
Wolf Hunter - Privilege Tracker
Tracks attacker privilege state throughout attack chains.
"""

from rich.console import Console

console = Console()

PRIVILEGE_LEVELS = [
    "unauthenticated",
    "authenticated",
    "low_privilege",
    "standard_user",
    "elevated_user",
    "administrator",
    "system_root",
]

PRIV_INDEX = {p: i for i, p in enumerate(PRIVILEGE_LEVELS)}


class PrivilegeTracker:
    """Track attacker privilege state changes across findings."""

    def __init__(self):
        self.current_state = "unauthenticated"
        self.state_history = ["unauthenticated"]
        self.transitions = []

    def evaluate_finding(self, node):
        """Determine how a finding changes attacker privilege."""
        text = (node.title + " " + node.description + " " + " ".join(node.enables)).lower()

        new_state = self.current_state

        # Check for privilege changes
        if any(k in text for k in ["system", "root", "rce", "remote code", "command execution"]):
            new_state = "system_root"
        elif any(k in text for k in ["admin", "administrator", "superuser", "control panel"]):
            new_state = "administrator"
        elif any(k in text for k in ["elevated", "privilege escalation", "sudo"]):
            new_state = "elevated_user"
        elif any(k in text for k in ["user access", "standard", "normal user"]):
            new_state = "standard_user"
        elif any(k in text for k in ["authenticated", "login", "session", "credential", "auth bypass"]):
            new_state = "authenticated"
        elif any(k in text for k in ["low privilege", "guest", "limited"]):
            new_state = "low_privilege"

        # Only record upward transitions
        if PRIV_INDEX.get(new_state, 0) > PRIV_INDEX.get(self.current_state, 0):
            self.transitions.append({
                "from": self.current_state,
                "to": new_state,
                "finding_id": node.id,
                "finding_title": node.title,
            })
            self.current_state = new_state
            self.state_history.append(new_state)

        return self.current_state

    def get_chain_progression(self, nodes):
        """Get privilege progression for a chain of nodes."""
        state = "unauthenticated"
        progression = [state]

        for node in nodes:
            text = (node.title + " " + node.description + " " + " ".join(node.enables)).lower()
            new_state = state

            if any(k in text for k in ["system", "root", "rce", "command execution"]):
                new_state = "system_root"
            elif any(k in text for k in ["admin", "administrator"]):
                new_state = "administrator"
            elif any(k in text for k in ["elevated", "privilege escalation"]):
                new_state = "elevated_user"
            elif any(k in text for k in ["authenticated", "login", "session", "credential"]):
                new_state = "authenticated"

            if PRIV_INDEX.get(new_state, 0) > PRIV_INDEX.get(state, 0):
                state = new_state
            progression.append(state)

        return progression

    def get_escalation_count(self):
        """Count number of privilege escalations."""
        return len(self.transitions)

    def get_max_privilege(self):
        """Get highest privilege achieved."""
        return self.current_state

    def reset(self):
        """Reset for a new chain analysis."""
        self.current_state = "unauthenticated"
        self.state_history = ["unauthenticated"]
        self.transitions = []

    def get_summary(self):
        return {
            "current_state": self.current_state,
            "history": self.state_history,
            "transitions": self.transitions,
            "escalation_count": len(self.transitions),
        }
