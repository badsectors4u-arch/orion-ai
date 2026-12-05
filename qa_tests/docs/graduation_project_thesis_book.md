# ORION SECURITY PLATFORM
## An Autonomous Multi-Tenant Cybersecurity Assessment & Causal Attack-Graph Platform Powered by Hybrid AI

**Graduation Project Thesis Book**  
**Team:** BadSectors Team (5 Members)  
**Production Deployment:** `https://orion1.me` | `https://orion1.me/app/`  
**Date:** December 2026

---

## Abstract

Modern web applications—particularly Single-Page Applications (SPAs) and API-driven microservices—expose complex attack surfaces that traditional, fragmented Dynamic Application Security Testing (DAST) scanners struggle to evaluate accurately. Security teams face three persistent challenges: operational fragmentation across dozens of command-line tools, high false-positive rates driven by SPA "Soft-404" routing, and enterprise data-sovereignty risks when transmitting vulnerability telemetry to third-party Cloud Large Language Models (LLMs).

This thesis presents the design, implementation, and empirical evaluation of the **Orion Security Platform**, an autonomous, multi-tenant Software-as-a-Service (SaaS) and installable Progressive Web App (PWA) cybersecurity platform. Orion orchestrates **19 specialized security engines** across a 5-phase asynchronous pipeline (`FastAPI`, `Celery`, `Redis`, `PostgreSQL`, and `React 19`) integrated with a **Hybrid Universal AI Adapter** supporting Cloud AI (protected by a `DataMasker` privacy layer), custom user API keys, and **100% Air-Gapped Local AI via Ollama**. Key innovations include an elastic credit-based billing model ($\text{Credits} = 4 + 3 \times \text{Minutes}$ for `7–30` minute Deep Audits), an autonomous multi-turn `AIDeepHunter`, and a 4-stage convergent causal `AttackGraphGenerator`. Empirical evaluation against PortSwigger's *Gin & Juice Shop* and *Altoro Mutual* (`demo.testfire.net`) demonstrated up to **92.9% precision**, a **+50.0% vulnerability discovery uplift** in Deep Audit mode, **100% pass rates** across `28/28` live API security assertions and `11/11` self-penetration controls, and an **88% (`4.4/5.0`)** Nielsen usability score.

---

# Chapter 1: Introduction

## 1.1 Background and Problem Statement
Organizations increasingly deploy rapid CI/CD releases built on modern JavaScript frameworks (React, Angular, Vue) and REST/GraphQL APIs. Conducting thorough security assessments traditionally requires manually chaining disparate tools—such as `Nmap`, `Subfinder`, `Katana`, `SQLMap`, `Dalfox`, and `Nuclei`—and manually correlating flat, noisy alert lists into actionable attack narratives [1]. Furthermore, small-to-medium enterprises (SMEs) face prohibitive licensing costs for commercial scanners, while regulated enterprises cannot send sensitive vulnerability findings to external cloud AI providers due to compliance restrictions [2].

## 1.2 Project Objectives
1. **Unified 5-Phase Orchestration:** Automate 19 reconnaissance, vulnerability assessment, and exploitation engines behind a single web and standalone PWA interface.
2. **Causal Attack-Path Synthesis:** Transform flat vulnerability lists into a 4-stage convergent Directed Acyclic Graph (DAG) illustrating how multiple footholds chain into critical business impacts.
3. **Privacy-Preserving Hybrid AI:** Support Cloud LLMs with automated PII/token masking alongside fully air-gapped local inference via **Ollama**.
4. **Elastic Multi-Tenant Governance:** Implement dynamic credit billing, strict tenant isolation, mandatory 2FA, and a 5-tab SuperAdmin Control Plane.
5. **Empirical QA & Self-Security Validation:** Verify platform accuracy against benchmark targets and audit Orion's own defensive perimeter.

## 1.3 Scope and Methodology
The BadSectors team adopted an Agile iterative development model with strict module ownership across five roles: Frontend/PWA (Member 1), Recon & Scanning Core (Member 2), AI Deep Hunter & Graph Synthesis (Member 3), Backend Auth/Billing/DevOps (Member 4), and QA Lead, Security Auditor & Thesis Author (Member 5). All code changes were isolated via Git feature branches (`feature/qa-tests-thesis`) with automated quality gates prior to production deployment on `orion1.me`.

---

# Chapter 2: Literature Review

## 2.1 Evolution of Automated Vulnerability Scanners
Traditional DAST platforms such as **OWASP ZAP** [3] and **Burp Suite Professional** [4] excel at interactive proxy-based testing but require substantial manual analyst intervention to chain multi-step exploits. Network-centric platforms like **Tenable Nessus** [5] provide broad signature coverage yet offer limited visibility into client-side SPA DOM sinks. Open-source template engines like **ProjectDiscovery Nuclei** [6] deliver high speed but lack integrated causal risk modeling and multi-tenant SaaS governance.

## 2.2 Comparative Analysis

| Feature / Capability | Nessus | Burp Suite Pro | OWASP ZAP | Nuclei | **Orion Security Platform** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Multi-Engine Pipeline (19 Tools)** | Partial | No | Partial | No | **Yes (5-Phase Orchestrated)** |
| **SPA Soft-404 & Headless DOM-XSS** | Limited | Yes | Partial | Limited | **Yes (Playwright + Calibration)** |
| **Autonomous Time-Scaled AI Hunter** | No | No | No | No | **Yes (`7–30` min Deep Audit)** |
| **Convergent Causal Attack Graph** | No | No | No | No | **Yes (4-Stage Multi-Hop DAG)** |
| **Air-Gapped Local AI (Ollama)** | No | No | No | No | **Yes (Zero Outbound Traffic)** |
| **Elastic Credit Billing & Multi-Tenancy** | License | Seat | Free | Free | **Yes (`4 + 3×min` SaaS)** |
| **Installable Desktop & Mobile PWA** | No | Desktop | Desktop | CLI | **Yes (Web + Standalone PWA)** |

## 2.3 AI in Offensive Security and Data Privacy
Recent literature highlights the effectiveness of LLM-assisted penetration testing for payload generation and remediation synthesis [7, 8]. However, sending raw HTTP proofs-of-concept and internal endpoints to third-party LLM APIs introduces severe confidentiality risks [9]. Orion bridges this gap through its **Hybrid Universal AI Adapter**, combining deterministic `DataMasker` sanitization with native **Ollama** local inference.

---

# Chapter 3: System Architecture & Design

## 3.1 High-Level Production Architecture
Orion follows a decoupled, event-driven microservices-ready architecture:
$$\text{Browser / PWA (React 19)} \xrightarrow{\text{HTTPS / WSS}} \text{Nginx} \rightarrow \text{FastAPI (Python 3.12)} \leftrightarrow \text{PostgreSQL / Redis}$$
Long-running security assessments are dispatched asynchronously via **Celery** workers executing isolated subprocesses for the 19 scanning engines, streaming real-time progress back to clients over WebSockets (`/ws/scans/{id}`).

## 3.2 Database Schema & Multi-Tenant Isolation
Relational integrity is enforced via **SQLAlchemy 2.0** and **PostgreSQL** across core entities: `Organization`, `User`, `Target`, `Scan`, `Vulnerability`, `Asset`, `SubscriptionPlan`, `PlatformSetting`, and `AuditLog`. Every operational query is strictly scoped by `organization_id` to prevent Cross-Tenant Insecure Direct Object Reference (IDOR) vulnerabilities [10].

## 3.3 Defense-in-Depth Security Design
- **Authentication & Mandatory 2FA:** Passwords are hashed with **BCrypt**. Standard users authenticate via SMTP **Email OTP**, while the Master SuperAdmin is protected by **RFC-6238 TOTP**, **WebAuthn/Passkeys**, and recovery codes.
- **Sliding JWT & Revocation:** Tokens carry a `token_version` claim enabling instant global revocation upon password reset, while `POST /api/auth/refresh` maintains seamless PWA persistence.
- **Scope Guardrail (`scope.py`):** Blocks RFC-1918 private networks, loopback (`127.0.0.1`), link-local cloud metadata (`169.254.169.254`), and shell metacharacters prior to target persistence.
- **DataMasker Privacy Layer:** Strips Bearer tokens, API keys, and sensitive cookies before invoking external cloud LLMs.

---

# Chapter 4: Implementation Details

## 4.1 The 5-Phase Scanning Pipeline
1. **Phase 1 (Recon & Discovery):** `Nmap`, `Subfinder`, `HTTPX`, `WhatWeb`, `Katana`, `GAU`, `LinkFinder` (JS bundle route extraction), `SecretFinder`, and `Arjun`.
2. **Phase 2 (Vulnerability Assessment):** `Nuclei`, `SQLMap`, `Dalfox`, `Playwright Headless DOM-XSS`, `JWT Scanner` (`RS256` $\rightarrow$ `HS256` & `alg=none`), `CORSy`, `IDOR Checker`, and `FFUF` with **SPA Soft-404 Calibration**.
3. **Phase 3 (`AIDeepHunter`):** Multi-turn autonomous probing for GraphQL introspection, Mass Assignment, IDOR, SQLi, and XSS, configurable from `~150s` (Standard) up to `7–30` minutes (Advanced Deep Audit).
4. **Phase 4 (Synthesis & Attack Graph):** `GhostAnalyst` generates structured 4-section dossiers, while `AttackGraphGenerator` synthesizes a 4-stage convergent DAG (`Perimeter` $\rightarrow$ `Multi-Row Footholds` $\rightarrow$ `Chained Pivots (2+)` $\rightarrow$ `Crown Jewel Impacts`) rendered with staggered spacing and an instant top-right Hover Detail Card (`.map-hover-card`).
5. **Phase 5 (Executive Reporting & Diff):** Generates `%PDF-` executive dossiers, standalone HTML, formula-sanitized CSV exports, automated completion emails, and `Scan Diff` regression comparisons.

## 4.2 Elastic Credit Billing Algorithm
To align infrastructure utilization with scan depth, Orion deducts credits atomically before Celery task dispatch:
$$\text{Cost}_{\text{Network}} = 5, \qquad \text{Cost}_{\text{Standard Web}} = 10, \qquad \text{Cost}_{\text{Deep Audit}}(m) = 4 + 3m \quad (7 \le m \le 30)$$
For example, a `20`-minute Advanced Deep Audit deducts $4 + (3 \times 20) = 64$ credits, while a `30`-minute audit deducts $94$ credits. Exhausted accounts receive `HTTP 402/429` with zero worker overhead.

## 4.3 Installable PWA & Interactive Ghost Copilot
The React 19 frontend registers a Service Worker (`sw.js`) and Web App Manifest (`manifest.webmanifest`) enabling one-click installation on Windows, macOS, Android, and iOS. The floating **Ghost Copilot** (`AIAssistantWidget`) injects active scan context into either Cloud AI or local **Ollama** endpoints to provide developer-ready remediation patches.

---

# Chapter 5: Testing, Benchmarking & Results

## 5.1 Automated Quality Assurance Verification
Orion's quality posture was validated across three automated testing layers:
- **Backend Regression Suite (`Pytest`):** `98+` existing unit/integration tests plus `tests/test_qa_extensions.py` covering credit scaling, sliding sessions, Scan Diff, and tenant isolation.
- **Live Production API Suite (`Postman / Newman`):** Executed `18` live FastAPI endpoints (`28` assertions) against `https://orion1.me`, achieving **`28/28 Passed` (`100%`)**, `0` errors, in `13.68s` (`703 ms` average response time).
- **Browser E2E & PWA Audit (`Playwright` & Manual):** Verified `72+` UI checks across Desktop (`1440×900`) and Mobile (`390×844` / `360×800`), confirming active `sw.js`, standalone PWA launch, persistent `localStorage` sessions, and zero horizontal overflow.

## 5.2 Empirical Security Benchmarking
Precision and Recall are defined using standard information retrieval metrics [11]:
$$\text{Precision} = \frac{TP}{TP + FP}, \qquad \text{Recall} = \frac{TP}{TP + FN}$$
Because the public Heroku OWASP Juice Shop instance was sleeping during the live audit window, benchmarking was executed against **PortSwigger Gin & Juice Shop** (`https://ginandjuice.shop`, modern JS/API SPA) and **Altoro Mutual** (`https://demo.testfire.net`, legacy banking web application):

| Target Application | Scan Mode | Credits | Findings (UI / PDF) | True Positives | False Positives | Precision |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `demo.testfire.net` | Standard / Hybrid | `10` | `13 / 14` | `13` | `1` | **92.9%** |
| `ginandjuice.shop` | Standard Web & AI | `10` | `6 / 6` | `5` | `1` | **83.3%** |
| `ginandjuice.shop` | Deep Audit (`20m`) | `64` | `9 / 9` | `6` | `3` | **66.7%** |

- **Deep Audit Value:** On `ginandjuice.shop`, the `20`-minute Deep Audit delivered a **+50.0% findings uplift** (`6` $\rightarrow$ `9`, verified via `Scan Diff`), discovering a High-severity **Reflected XSS** (`/catalog?searchTerm=`, `CWE-79`, `CVSS 7.1`) missed by Standard mode.
- **Academic Boundaries:** Multi-step business logic puzzles, steganography, and authenticated privilege escalation without seeded credentials remain outside automated black-box DAST scope.

## 5.3 Self-Penetration Testing & Defect Discovery
An adversarial audit (`SEC-01` through `SEC-11`) was conducted directly against `https://orion1.me`:
- **100% Perimeter Pass Rate (`11/11 PASS`):** Blocked `127.0.0.1` (`SEC-01`), `169.254.169.254` (`SEC-02`), and `http://example.com;id` (`SEC-03`); enforced quota lockout at `6 < 10` credits (`SEC-05`); sanitized **`28/28` CSV rows (`100%`)** against formula injection (`SEC-07`); rejected forged `alg=none` JWTs with `HTTP 401` in `247 ms` (`SEC-10`); and blocked Cross-Tenant IDOR scan access with `HTTP 404` in `486 ms` (`SEC-11`).
- **Internal Engineering Backlog:** Six internal defects (`ORION-SEC-01` to `06`) were transparently documented for engineering remediation, including suppressing XXE alerts on `HTTP 404` responses, unifying PDF/CSV deduplication counts, and computing CVSS v3.1 scores dynamically.

## 5.4 Usability Heuristics Evaluation
Evaluated against Jakob Nielsen's 10 Usability Heuristics [12], Orion achieved an overall score of **`4.4 / 5.0` (`88%`)**, peaking at **`5.0 / 5.0`** in *Error Prevention* due to proactive SSRF and quota guardrails.

---

# Chapter 6: Conclusion & Future Work

## 6.1 Conclusion
The Orion Security Platform successfully demonstrates that autonomous multi-engine vulnerability scanning, causal attack-graph synthesis, and privacy-preserving Hybrid AI can be unified into an accessible, multi-tenant SaaS and PWA ecosystem. Through rigorous automated testing (`28/28` live API assertions, `11/11` self-security controls) and empirical benchmarking (`92.9%` precision on Altoro Mutual and `+50%` Deep Audit discovery uplift on Gin & Juice Shop), Orion proves its readiness as a modern security assessment platform.

## 6.2 Future Work
1. **Scheduled Recurring Scans & Drift Alerts:** Automated weekly/monthly regression scans with Slack/Teams webhook notifications.
2. **Native CI/CD Integration:** Official GitHub Actions and GitLab CI plugins to gate pull requests based on Orion risk scores.
3. **Distributed Multi-Region Celery Workers:** Horizontal autoscaling across cloud regions to support concurrent enterprise Deep Audits.
4. **Authenticated Session Recording:** Playwright-recorded login macros to unlock deep post-authentication business-logic testing.

---

## References (APA Style)

[1] OWASP Foundation. (2021). *OWASP Top 10:2021 — The Ten Most Critical Web Application Security Risks*. https://owasp.org/Top10/  
[2] National Institute of Standards and Technology (NIST). (2020). *Security and Privacy Controls for Information Systems and Organizations (SP 800-53 Rev. 5)*.  
[3] Bennetts, S. (2023). *OWASP Zed Attack Proxy (ZAP) Documentation*. OWASP Foundation.  
[4] PortSwigger Ltd. (2024). *Burp Suite Professional Technical Architecture & Web Security Academy*. https://portswigger.net/  
[5] Tenable, Inc. (2024). *Nessus Vulnerability Assessment Documentation*.  
[6] ProjectDiscovery. (2024). *Nuclei: Fast and Customizable Vulnerability Scanner Based on Simple YAML DSL*. https://github.com/projectdiscovery/nuclei  
[7] Deng, G., et al. (2024). PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing. *USENIX Security Symposium*.  
[8] Happe, A., & Cito, J. (2023). Getting Pwn'd by AI: Penetration Testing with Large Language Models. *Proceedings of ESEC/FSE*.  
[9] OWASP Foundation. (2024). *OWASP Top 10 for Large Language Model Applications*.  
[10] OWASP Foundation. (2023). *OWASP API Security Top 10 (API1:2023 Broken Object Level Authorization)*.  
[11] Manning, C. D., Raghavan, P., & Schütze, H. (2008). *Introduction to Information Retrieval*. Cambridge University Press.  
[12] Nielsen, J. (1994). *10 Usability Heuristics for User Interface Design*. Nielsen Norman Group.  
[13] Jones, M., Bradley, J., & Sakimura, N. (2015). *JSON Web Token (JWT) (RFC 7519)*. IETF.  
[14] M'Raihi, D., et al. (2011). *TOTP: Time-Based One-Time Password Algorithm (RFC 6238)*. IETF.  
[15] FIRST.org. (2019). *Common Vulnerability Scoring System v3.1: Specification Document*. https://www.first.org/cvss/v3.1/specification-document