"""People, roles and permissions (role-based access control).

Every human-facing action goes through `AccessControl.require`, and every
denial is recorded. Separation of duties: no single person may both control
keys or policy AND read sealed content, so a compromised admin or key
custodian still cannot see what agents said.

| Role          | Can                                                         | Cannot                         |
|---------------|-------------------------------------------------------------|--------------------------------|
| user          | see the plain status of their own requests                  | see anyone else's; see content |
| auditor       | redeem a one-time view token for an assigned span; decide   | assign cases; touch keys       |
| moderator     | assign reviewers; break ties (with its own one-time token); lift quarantines | touch keys; change policy |
| key_custodian | authorise key-batch generation and revocation               | view or decide anything        |
| admin         | change policy thresholds; assign roles                      | view or decide anything        |
| developer     | read redacted logs, the lookup table and metrics            | view sealed spans; decide      |
"""
from __future__ import annotations

ROLE_PERMISSIONS = {
    "user": {"view_own_status"},
    "auditor": {"view_case_summary", "redeem_view_token", "decide"},
    "moderator": {"view_case_summary", "assign_reviewers", "break_tie", "redeem_view_token", "decide",
                  "manage_quarantine"},
    "key_custodian": {"generate_keys", "revoke_keys"},
    "admin": {"set_policy", "assign_roles"},
    "developer": {"view_redacted_logs", "view_lookup_table", "view_metrics"},
}

# Separation of duties: these role pairs may not be held by one person.
INCOMPATIBLE = [
    {"admin", "auditor"}, {"admin", "moderator"},
    {"key_custodian", "auditor"}, {"key_custodian", "moderator"},
    {"developer", "auditor"}, {"developer", "moderator"},
]


class PermissionDenied(Exception):
    pass


class AccessControl:
    def __init__(self, log_fn=None):
        self.roles: dict[str, set[str]] = {}
        self.denials: list[dict] = []
        self._log = log_fn or (lambda rec: None)

    def add(self, person: str, *roles: str):
        new = set(self.roles.get(person, set())) | set(roles)
        unknown = new - set(ROLE_PERMISSIONS)
        if unknown:
            raise ValueError(f"unknown role(s): {unknown}")
        for pair in INCOMPATIBLE:
            if pair <= new:
                raise ValueError(f"separation of duties: {person} cannot hold both {sorted(pair)}")
        self.roles[person] = new

    def assign_role(self, by: str, person: str, role: str):
        self.require(by, "assign_roles", f"give {person} role {role}")
        if by == person:
            raise PermissionDenied("nobody may grant themselves a role")
        self.add(person, role)
        self._log({"event": "role_assigned", "by": by, "person": person, "role": role})

    def has(self, person: str, perm: str) -> bool:
        return any(perm in ROLE_PERMISSIONS[r] for r in self.roles.get(person, ()))

    def require(self, person: str, perm: str, context: str = ""):
        if not self.has(person, perm):
            rec = {"event": "permission_denied", "person": person, "permission": perm, "context": context}
            self.denials.append(rec)
            self._log(rec)
            raise PermissionDenied(f"{person} lacks '{perm}' ({context})")

    def people_with(self, role: str) -> list[str]:
        return sorted(p for p, rs in self.roles.items() if role in rs)
