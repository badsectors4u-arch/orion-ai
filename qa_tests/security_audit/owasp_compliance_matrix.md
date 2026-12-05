# Orion Security Platform — OWASP Top 10 (2021) Coverage & Benchmarking Matrix

- **Platform Evaluated:** Orion Autonomous Security Platform (19 Integrated Engines + `AIDeepHunter`)
- **Primary Benchmark Targets:**
  1. **PortSwigger Gin & Juice Shop** (`https://ginandjuice.shop` — Modern JavaScript/API SPA benchmark target; selected as primary live SPA after public Heroku OWASP Juice Shop instance was unresponsive during test window)
  2. **Altoro Mutual / IBM Demo Testfire** (`https://demo.testfire.net` — Legacy Banking Web Application)
- **Scan Modes Evaluated:** `Standard Web & AI` (`10 Credits`) vs. `Advanced Deep Audit — 20 Minutes` (`64 Credits`, `High Aggression`)

---

## 1. Empirical Benchmarking Summary

| Target Application | Architecture | Scan Mode | Credits | Findings (UI / PDF) | Severity Breakdown (PDF) | Risk Score | Verified True Positives | Precision |
| :--- | :--- | :--- | :---: | :---: | :--- | :---: | :---: | :---: |
| `demo.testfire.net` | Legacy JSP / .NET Banking | Standard / Hybrid | 10 | 13 / 14 | 2 Crit, 4 High, 5 Med, 2 Low, 1 Info | `92.3 / 100` | 13 / 14 | **92.9%** |
| `ginandjuice.shop` | Modern JS / API SPA | Standard Web & AI | 10 | 6 / 6 | 0 Crit, 1 High, 3 Med, 2 Low, 0 Info | `55.0 / 100` | 5 / 6 | **83.3%** |
| `ginandjuice.shop` | Modern JS / API SPA | Advanced Deep Audit (20m) | 64 | 9 / 9 | 0 Crit, 2 High, 5 Med, 2 Low, 0 Info | `61.7 / 100` | 6 / 9 | **66.7%** |

### Standard vs. Advanced Deep Audit (20m) Delta on `ginandjuice.shop`
- **Detection Uplift:** **+50.0%** total findings (`6` → `9`), verified via `Scan Diff & Regression Engine` (`10_scan_diff.jpg`: `0 Resolved`, `3 New Regressions`, `6 Persistent`).
- **Key Deep-Hunt Discovery:** `AIDeepHunter` identified **Reflected XSS in Catalog Search** (`GET /catalog?searchTerm='><img src=x onerror=alert(1)>`, `CWE-79`, `CVSS 7.1`, `HTTP 200`), which was completely missed by the Standard scan.

---

## 2. OWASP Top 10 (2021) Capability & Detection Matrix

| OWASP Category | Assigned Orion Engines | Empirical Detections & Architectural Coverage | Coverage Rating |
| :--- | :--- | :--- | :---: |
| **A01:2021 – Broken Access Control** | `IDOR Checker`, `FFUF`, `AIDeepHunter`, `CORSy` | Detected exposed `/admin/login.jsp` and `/bank/login.aspx` on `demo.testfire.net` (`CWE-200`). Supports BOLA/IDOR and Mass Assignment probing in Deep Audit mode. *(Note: Guest `/catalog/cart` flagged in Deep Audit requires stricter auth-state differentiation).* | **High** |
| **A02:2021 – Cryptographic Failures** | `SSL Scanner`, `HTTPX`, `Headers`, `SecretFinder` | Detected **Expired SSL Certificate** (`163 days expired`, `CVSS 9.1`) and missing **HSTS** (`Strict-Transport-Security`, `CWE-319`, `CVSS 5.4`) across both targets. Extracts exposed keys/tokens via `SecretFinder`. | **Full** |
| **A03:2021 – Injection (SQLi, XSS, XXE)** | `SQLMap`, `Dalfox`, `Playwright DOM-XSS`, `Arjun`, `AIDeepHunter` | Detected **Critical SQL Injection Auth Bypass** at `/doLogin` (`'admin' --'`, `CVSS 10.0`), **3 XSS flaws** on `demo.testfire.net` (`/search.jsp`, `/sendFeedback`, `/index.jsp?content=`), and **Reflected XSS** on `ginandjuice.shop` (`/catalog?searchTerm=`). *(XXE parser requires 404 suppression).* | **Full** |
| **A04:2021 – Insecure Design** | `AttackGraphGenerator`, `AIDeepHunter` | Synthesizes multi-hop causal attack chains combining low/medium footholds into critical crown-jewel impacts (`Admin Account Takeover`, `Database & PII Theft`, `Full Server & Root Access`) as proven in `05_attack_map.jpg`. | **High** |
| **A05:2021 – Security Misconfiguration** | `Headers`, `Nuclei`, `WhatWeb`, `FFUF` | Consistently detected missing `Content-Security-Policy` (`CWE-693`, `CVSS 7.5`), `X-Frame-Options` (`CWE-1021`), `X-Content-Type-Options` (`CWE-693`), `Referrer-Policy` (`CWE-200`), and `Apache-Coyote/1.1` banner disclosure. SPA Soft-404 calibration prevented false directory flooding on `ginandjuice.shop`. | **Full** |
| **A06:2021 – Vulnerable & Outdated Components** | `WhatWeb`, `LinkFinder`, `Nuclei` | Accurately fingerprinted end-of-life **AngularJS 1.7.7** (`/resources/js/angular_1-7-7.js`, `CWE-1104`, `CVSS 6.5`) on `ginandjuice.shop` and legacy `Apache-Coyote/1.1` on `demo.testfire.net`. | **Full** |
| **A07:2021 – Identification & Authentication Failures** | `JWT Scanner`, `SQLMap`, `AIDeepHunter` | Verified authentication bypass via SQLi on `/doLogin`. Engine includes `RS256 -> HS256` JWT key confusion and `alg=none` probing; platform enforces mandatory 2FA/TOTP/Passkeys on its own auth boundary. | **High** |
| **A08:2021 – Software & Data Integrity Failures** | `LinkFinder`, `SecretFinder`, `Nuclei` | Inspects client-side JS bundles for untrusted script sources and missing Subresource Integrity / CSP protections; platform enforces CSV formula sanitization (`28/28` rows). | **Moderate** |
| **A09:2021 – Security Logging & Monitoring Failures** | Platform SOC Telemetry & `AuditLog` | Platform provides real-time WebSocket scan telemetry, `Scan Diff & Regression` tracking (`10_scan_diff.jpg`), and SuperAdmin audit logs; external black-box DAST cannot directly inspect target server logs. | **Platform-Level** |
| **A10:2021 – Server-Side Request Forgery (SSRF)** | `Arjun`, `AIDeepHunter`, `scope.py` | Deep Hunter probes URL-accepting parameters for blind/canary SSRF; platform enforces strict CIDR/loopback/IMDS blocking (`127.0.0.1`, `169.254.169.254`) on its own ingestion layer (`01_ssrf_localhost.jpg`, `02_ssrf_metadata.jpg`). | **High** |

---

## 3. Academic Scope Boundaries (Automated DAST Limitations)

For scientific rigor, the following vulnerability classes remain outside automated black-box DAST coverage and require manual white-box or human-assisted review:
1. **Multi-Step Business Logic & Workflow Puzzles:** Multi-stage coupon abuse, race conditions in payment state machines, and domain-specific logic flaws without syntactic error or reflection indicators.
2. **Steganography & Cryptographic Oracles:** Hidden data inside binary media assets or custom client-side obfuscation challenges (e.g., OWASP Juice Shop steganography challenges).
3. **Authenticated Privilege Escalation Without Seeded Credentials:** Deep post-login horizontal/vertical IDOR paths when no valid low-privilege session cookie or test account is supplied prior to scan execution.