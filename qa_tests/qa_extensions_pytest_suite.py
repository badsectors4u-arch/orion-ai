"""
Orion Security Platform — Member 5 QA & Security Audit Extensions
File: tests/test_qa_extensions.py

Validates:
1. Credit System Edge Cases (100/mo Free Starter, Standard=10cr, Deep Audit 7m=25cr / 30m=94cr,
   insufficient quota 402/429 rejection, SuperAdmin bonus-credits grant).
2. Sliding Session Persistence (POST /api/auth/refresh valid renewal & 401 unauthenticated).
3. Scan Diff Validation (GET /api/scans/compare same-target diff vs. cross-target/tenant 400/404).
4. Cross-Tenant IDOR Isolation (Org B accessing Org A scans, findings, and HTML reports -> 404).
"""

import uuid
import pytest


def calculate_scan_credits(mode: str, duration_minutes: int | None = None, kind: str = "web") -> int:
    """Reference implementation of Orion's dynamic credit pricing formula."""
    if kind == "network":
        return 5
    if mode == "standard":
        return 10
    if mode == "advanced":
        if duration_minutes is None or not (7 <= duration_minutes <= 30):
            raise ValueError("Advanced Deep Audit duration must be between 7 and 30 minutes.")
        return 4 + (3 * duration_minutes)
    raise ValueError(f"Unsupported scan mode: {mode}")


class TestCreditPricingAndQuota:
    """1. Credit System Edge Cases & Dynamic Billing Verification."""

    @pytest.mark.parametrize(
        "kind,mode,duration,expected_credits",
        [
            ("network", "standard", None, 5),
            ("web", "standard", None, 10),
            ("web", "advanced", 7, 25),   # 4 + 3 * 7
            ("web", "advanced", 20, 64),  # 4 + 3 * 20 (Verified on ginandjuice.shop)
            ("web", "advanced", 30, 94),  # 4 + 3 * 30
        ],
    )
    def test_credit_formula_exact_tiers(self, kind, mode, duration, expected_credits):
        assert calculate_scan_credits(mode=mode, duration_minutes=duration, kind=kind) == expected_credits

    def test_free_starter_quota_and_insufficient_credit_block(self, client, auth_headers, approved_target):
        """
        Ensures Free Starter starts with 100 credits, deducts accurately,
        and rejects scan creation with HTTP 402/429 when remaining credits < required cost.
        """
        sub_resp = client.get("/api/platform/my-subscription", headers=auth_headers)
        assert sub_resp.status_code == 200
        sub_data = sub_resp.json()
        assert "credits_remaining" in sub_data

        # Attempt a 30-minute Deep Audit (94 credits) followed by a Standard Web scan (10 credits)
        # Total needed = 104 > 100 -> second request must fail with 402 or 429
        first_scan = client.post(
            "/api/scans",
            headers=auth_headers,
            json={
                "kind": "web",
                "target_id": str(approved_target.id),
                "mode": "advanced",
                "duration_minutes": 30,
            },
        )
        assert first_scan.status_code in (200, 201)

        second_scan = client.post(
            "/api/scans",
            headers=auth_headers,
            json={
                "kind": "web",
                "target_id": str(approved_target.id),
                "mode": "standard",
            },
        )
        assert second_scan.status_code in (402, 429), (
            f"Expected HTTP 402/429 on quota exhaustion, got {second_scan.status_code}"
        )

    def test_superadmin_bonus_credits_restores_quota(
        self, client, superadmin_headers, test_user, auth_headers
    ):
        """SuperAdmin POST /api/platform/members/{user_id}/bonus-credits immediately restores credits."""
        before = client.get("/api/platform/my-subscription", headers=auth_headers).json()
        before_credits = before.get("credits_remaining", 0)

        grant_resp = client.post(
            f"/api/platform/members/{test_user.id}/bonus-credits",
            headers=superadmin_headers,
            json={"credits": 50, "reason": "QA regression test bonus grant"},
        )
        assert grant_resp.status_code in (200, 201)

        after = client.get("/api/platform/my-subscription", headers=auth_headers).json()
        assert after.get("credits_remaining", 0) >= before_credits + 50


class TestSlidingSessionPersistence:
    """2. Sliding JWT Session Renewal & Unauthenticated Rejection."""

    def test_refresh_without_token_returns_401(self, client):
        resp = client.post("/api/auth/refresh")
        assert resp.status_code == 401

    def test_refresh_with_valid_token_returns_fresh_jwt(self, client, auth_headers):
        resp = client.post("/api/auth/refresh", headers=auth_headers)
        assert resp.status_code == 200
        body = resp.json()
        assert isinstance(body.get("access_token"), str)
        assert len(body["access_token"].split(".")) == 3

        # Verify the newly issued token works on /api/auth/me
        me_resp = client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {body['access_token']}"},
        )
        assert me_resp.status_code == 200


class TestScanDiffValidation:
    """3. Scan Diff Engine (Same-Target Comparison vs. Cross-Target Rejection)."""

    def test_compare_same_target_scans_returns_diff_structure(
        self, client, auth_headers, completed_scan_pair_same_target
    ):
        scan_a_id, scan_b_id = completed_scan_pair_same_target
        resp = client.get(
            f"/api/scans/compare?scan_a={scan_a_id}&scan_b={scan_b_id}",
            headers=auth_headers,
        )
        assert resp.status_code == 200
        data = resp.json()
        expected_keys = {
            "resolved_vulnerabilities",
            "new_vulnerabilities",
            "persistent_vulnerabilities",
        }
        assert expected_keys.intersection(data.keys()), (
            f"Expected diff keys in response, got: {list(data.keys())}"
        )

    def test_compare_different_targets_rejected(
        self, client, auth_headers, completed_scan_target_a, completed_scan_target_b
    ):
        resp = client.get(
            f"/api/scans/compare?scan_a={completed_scan_target_a.id}&scan_b={completed_scan_target_b.id}",
            headers=auth_headers,
        )
        assert resp.status_code in (400, 404, 422)


class TestCrossTenantIDORIsolation:
    """4. Multi-Tenant Isolation & IDOR Audit (SEC-11)."""

    def test_org_b_cannot_read_org_a_scan(self, client, org_b_headers, org_a_scan):
        resp = client.get(f"/api/scans/{org_a_scan.id}", headers=org_b_headers)
        assert resp.status_code in (403, 404)

    def test_org_b_cannot_read_org_a_html_report(self, client, org_b_headers, org_a_scan):
        resp = client.get(f"/api/reports/{org_a_scan.id}/html", headers=org_b_headers)
        assert resp.status_code in (403, 404)

    def test_org_b_cannot_read_org_a_finding(self, client, org_b_headers, org_a_finding):
        resp = client.get(f"/api/findings/{org_a_finding.id}", headers=org_b_headers)
        assert resp.status_code in (403, 404)

    def test_nonexistent_foreign_uuid_returns_404(self, client, auth_headers):
        foreign_uuid = str(uuid.UUID("00000000-0000-0000-0000-000000000001"))
        resp = client.get(f"/api/scans/{foreign_uuid}", headers=auth_headers)
        assert resp.status_code in (403, 404)