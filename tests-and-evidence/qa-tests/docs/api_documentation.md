# Orion Security Platform — Official REST & WebSocket API Reference

- **Base URL (Production):** `https://orion1.me`
- **Authentication Scheme:** `Authorization: Bearer <JWT_ACCESS_TOKEN>`
- **Content-Type:** `application/json`
- **Live Verification Status:** `28/28` Postman API Suite assertions passed (`0` failures, `703 ms` avg response time)

---

## 1. Platform Health, Policy & Plans

| Method | Endpoint | Auth | Description | Verified Status |
| :---: | :--- | :---: | :--- | :---: |
| `GET` | `/api/platform/public-policy` | Public | Returns platform legal policy, rate limits, and public configuration | `200 OK` |
| `GET` | `/api/platform/plans` | Public | Returns the 4 credit-based subscription tiers (`free`, `starter`, `pro`, `enterprise`) | `200 OK` |

---

## 2. Authentication, MFA & Sliding Sessions

| Method | Endpoint | Auth | Description | Verified Status |
| :---: | :--- | :---: | :--- | :---: |
| `POST` | `/api/auth/register` | Public | Registers a new account; returns `mfa_required: true` and `mfa_token` | `201 Created` |
| `POST` | `/api/auth/login` | Public | Authenticates via `account` (email or username) + `password`; triggers 2FA | `200 OK` |
| `POST` | `/api/auth/mfa/email-otp` | MFA Token | Verifies 6-digit SMTP Email OTP and issues JWT `access_token` | `200 OK` |
| `POST` | `/api/auth/mfa/totp` | MFA Token | Verifies RFC-6238 TOTP code (SuperAdmin / 2FA users) | `200 OK` |
| `POST` | `/api/auth/mfa/webauthn/begin` | MFA Token | Initiates FIDO2/WebAuthn Passkey challenge | `200 OK` |
| `GET` | `/api/auth/me` | Bearer JWT | Returns current user identity, role, permissions, and organization | `200 OK` / `401` |
| `POST` | `/api/auth/refresh` | Bearer JWT | Issues a fresh sliding JWT preserving `token_version` and user claims | `200 OK` / `401` |

### Security Notes
- Requests without a valid `Authorization: Bearer` header receive `401 Unauthorized`.
- Tampered or unsigned JWTs (`alg=none`) are rejected immediately with `401 Unauthorized` (verified in `SEC-10`).

---

## 3. Target Scope & SSRF Guardrails

| Method | Endpoint | Auth | Description | Verified Status |
| :---: | :--- | :---: | :--- | :---: |
| `POST` | `/api/targets` | Bearer JWT | Registers an authorized `web` or `network` target (`i_am_authorized: true`) | `201 Created` / `422` |
| `POST` | `/api/targets/check-scope` | Bearer JWT | Pre-validates a hostname or IP against `scope.py` SSRF rules | `200 OK` |
| `POST` | `/api/targets/{target_id}/approve` | Admin JWT | Approves a pending target for scanning | `200 OK` |

**Example SSRF Rejection (`POST /api/targets` with `127.0.0.1`):**
Returns `HTTP 422 Unprocessable Entity` before any database record or scanner task is created.

---

## 4. Scans, Live Telemetry & Scan Diff

| Method | Endpoint | Auth | Description | Verified Status |
| :---: | :--- | :---: | :--- | :---: |
| `GET` | `/api/scans` | Bearer JWT | Lists all scans scoped strictly to the authenticated user's organization | `200 OK` |
| `POST` | `/api/scans` | Bearer JWT | Creates a scan (`mode`: `standard` or `advanced`, `duration_minutes`: `7..30`); enforces credit quota (`402`/`429`) | `201 Created` |
| `POST` | `/api/scans/{scan_id}/approve` | Admin JWT | Approves the generated scan plan and dispatches Celery workers | `200 OK` |
| `GET` | `/api/scans/{scan_id}` | Bearer JWT | Returns full scan metadata, findings summary, and 4-stage `attack_graph` | `200 OK` / `404` |
| `GET` | `/api/scans/{scan_id}/findings` | Bearer JWT | Returns detailed vulnerability list for the specified scan | `200 OK` |
| `GET` | `/api/scans/compare` | Bearer JWT | Compares two scans on the same target (`?scan_a={uuid}&scan_b={uuid}`) | `200 OK` |
| `WS` | `/ws/scans/{scan_id}` | Bearer JWT | Real-time WebSocket stream for 5-phase scan progress and live logs | `101 Switching` |

*Tenant Isolation (`SEC-11`): Requesting a `scan_id` belonging to another organization returns `HTTP 404 Not Found`.*

---

## 5. Executive Reports, Threat Intel, Knowledgebase & AI Copilot

| Method | Endpoint | Auth | Description | Verified Status |
| :---: | :--- | :---: | :--- | :---: |
| `GET` | `/api/reports/{scan_id}/html` | Bearer JWT | Generates a standalone interactive HTML executive report | `200 OK` |
| `GET` | `/api/reports/{scan_id}/csv` | Bearer JWT | Exports findings as formula-sanitized CSV (`=`, `+`, `-`, `@` escaped) | `200 OK` |
| `GET` | `/api/scans/{scan_id}/pdf` | Bearer JWT | Generates a binary Executive PDF report (`%PDF-` signature) | `200 OK` |
| `POST` | `/api/threats/breach-check` | Bearer JWT | Queries Dark Web breach intelligence (`{"email": "..."}`) at `0` credit cost | `200 OK` |
| `GET` | `/api/knowledgebase` | Bearer JWT | Lists built-in OWASP remediation articles | `200 OK` |
| `GET` | `/api/knowledgebase/{id}` | Bearer JWT | Retrieves a specific OWASP Knowledgebase article | `200 OK` |
| `POST` | `/api/ai/chat` | Bearer JWT | Sends a contextual prompt (`{"message": "..."}`) to Ghost Copilot | `200 OK` |

---

## 6. SuperAdmin Platform Control Plane

| Method | Endpoint | Auth | Description |
| :---: | :--- | :---: | :--- |
| `GET` | `/api/platform/my-subscription` | Bearer JWT | Returns current user plan and `credits_remaining` telemetry |
| `GET` / `PUT` | `/api/platform/settings` | SuperAdmin | Reads or updates live credit pricing, rate limits, and feature toggles |
| `POST` | `/api/platform/members/{user_id}/bonus-credits` | SuperAdmin | Grants instant bonus scan credits to a specific user |
| `GET` | `/api/platform/audit-logs` | SuperAdmin | Retrieves immutable platform security and administrative audit logs |