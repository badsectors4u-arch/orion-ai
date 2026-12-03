"""Role-based access control. Each role is a strict subset of the one above it."""
from enum import Enum


class Role(str, Enum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"  # Viewer / Auditor


VIEWER_PERMS = frozenset({
    "dashboard:read", "scans:read", "findings:read", "assets:read",
    "network:read", "reports:read", "audit:read", "targets:read",
})
ANALYST_PERMS = VIEWER_PERMS | frozenset({
    "scans:run", "scans:cancel", "targets:manage", "findings:triage", "reports:create",
})
ADMIN_PERMS = ANALYST_PERMS | frozenset({
    "users:manage", "settings:manage", "agents:manage", "targets:approve",
})

PERMISSIONS = {Role.ADMIN: ADMIN_PERMS, Role.ANALYST: ANALYST_PERMS, Role.VIEWER: VIEWER_PERMS}
VALID_ROLES = frozenset(r.value for r in Role)


def permissions_for(role: str) -> frozenset:
    try:
        return PERMISSIONS[Role(role)]
    except ValueError:
        return frozenset()


def has_permission(role: str, permission: str) -> bool:
    return permission in permissions_for(role)
