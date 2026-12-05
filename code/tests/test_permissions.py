from orion.password_policy import validate_password
from orion.permissions import ADMIN_PERMS, ANALYST_PERMS, VIEWER_PERMS, has_permission


def test_roles_are_strict_subsets():
    assert VIEWER_PERMS < ANALYST_PERMS < ADMIN_PERMS


def test_viewer_is_read_only():
    assert has_permission("viewer", "reports:read")
    assert has_permission("viewer", "targets:read")
    assert not has_permission("viewer", "targets:manage")
    assert not has_permission("viewer", "scans:run")
    assert not has_permission("viewer", "users:manage")


def test_analyst_can_scan_but_not_manage_users():
    assert has_permission("analyst", "scans:run")
    assert not has_permission("analyst", "users:manage")
    assert has_permission("analyst", "targets:manage")
    assert not has_permission("analyst", "targets:approve")   # only Admins approve public targets


def test_admin_has_everything():
    assert has_permission("admin", "users:manage") and has_permission("admin", "scans:run")


def test_unknown_role_has_nothing():
    assert not has_permission("hacker", "dashboard:read")


def test_password_policy():
    assert validate_password("Str0ng!Passphrase#9") == []
    assert validate_password("short1A!")
    assert validate_password("alllowercaseletters")
    assert validate_password("Johnsmith-Pass123!", username="johnsmith")
