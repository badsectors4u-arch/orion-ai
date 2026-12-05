# Orion Security Platform — Usability Heuristics (Nielsen's 10) & PWA Audit Report

- **Application Audited:** Orion Security Platform (`https://orion1.me` & `https://orion1.me/app/`)
- **Evaluator:** Member 5 — QA Lead & UX Auditor
- **Environments Tested:**
  - Desktop Standalone PWA (`Windows 10`, Edge/Chrome App Window — `04_pwa_desktop.jpg`)
  - Mobile Viewport Emulation (`360×800` Samsung Galaxy A55 + DevTools Service Worker Inspection — `04b_pwa_mobile_emulated.jpg`)

---

## 1. Evaluation Against Jakob Nielsen's 10 Usability Heuristics

| # | Usability Heuristic | Score (1–5) | Empirical Observations & Evidence |
| :---: | :--- | :---: | :--- |
| **1** | **Visibility of System Status** | **4.5 / 5** | Live scan progress bars (`100% Done`), real-time credit meter (`80/100` → `70/100` → `6/100`), `Scope Guardrail Active` badge, and `Live Intelligence Active` pill provide immediate system feedback (`03b`, `07`, `08`, `09`). *Minor bug:* Cancelled scans remain counted in `Completed Dossiers: 5` (`12_scan_reports_bug.jpg`). |
| **2** | **Match Between System & Real World** | **4.5 / 5** | Security concepts map cleanly to analyst workflows (`Perimeter → Footholds → Chained Pivots → Target Impacts` in `05_attack_map.jpg`, `Baseline vs. Comparison` in `10_scan_diff.jpg`, and clear CWE/CVSS chips). |
| **3** | **User Control and Freedom** | **4.0 / 5** | Users can cancel running scans, revoke authorized targets (`Revoke` CTA in `03b_authorization_gate.jpg`), switch between Executive PDF / HTML / CSV exports, and query the floating Ghost Copilot on demand (`06_ghost_copilot.jpg`). |
| **4** | **Consistency and Standards** | **4.5 / 5** | Unified dark SOC design language, consistent left sidebar grouping (`Operations`, `Intelligence`, `Governance`), and standardized severity color coding (`Critical` red, `High` orange, `Medium` yellow, `Low` blue). |
| **5** | **Error Prevention** | **5.0 / 5** | Excellent guardrails: blocks `127.0.0.1` (`01`), `169.254.169.254` (`02`), and `;id` shell characters (`03`) before submission, and disables scan launch when credits are insufficient (`11_quota_exhaustion.jpg`). *UX Enhancement:* Warn users if `Scan A` is newer than `Scan B` in `Scan Diff`. |
| **6** | **Recognition Rather Than Recall** | **4.5 / 5** | Quick-lookup email presets (`test@gmail.com`, `admin@company.com` in `07_breach_check.jpg`), preset Deep Audit duration pills (`7m · 25cr`, `12m · 40cr`, `20m · 64cr`, `30m · 94cr`), and quick-prompt chips in Ghost Copilot reduce memory load. |
| **7** | **Flexibility and Efficiency of Use** | **4.5 / 5** | Supports rapid `Standard` scans (`10 cr`) for quick triage alongside configurable `7–30 min` Deep Audits, one-click CSV/PDF exports, and standalone Desktop PWA shortcuts (`04_pwa_desktop.jpg`). |
| **8** | **Aesthetic and Minimalist Design** | **4.0 / 5** | High-contrast SOC cards and compact multi-row attack graph nodes (`05_attack_map.jpg`) avoid clutter. *Minor issues:* Long titles truncate abruptly in PDF tables (`content-security-pol`), and the `Add target` modal clips the bottom of the `Register target` button on standard laptop viewports (`01`–`03`). |
| **9** | **Help Users Recognize, Diagnose, and Recover from Errors** | **4.5 / 5** | Validation banners explain exact failure causes and remedies (e.g., *"Not enough scan credits (6 available, 10 required). Reduce audit duration or request an upgrade."* in `11_quota_exhaustion.jpg`). |
| **10** | **Help and Documentation** | **4.0 / 5** | Built-in `OWASP Knowledgebase`, inline helper banners (`How this page works` in `03b`), and context-aware `Ghost Copilot` (`Scan Context` badge in `06`) assist users in-app. *Defect:* Raw `##` Markdown symbols and `LTR` alignment degrade Arabic responses in Ghost Copilot. |

**Overall Nielsen Usability Score:** **4.4 / 5.0 (88% — Strong Production Usability)**

---

## 2. PWA, Responsive Layout & Interactive Graph Verification

1. **Desktop Standalone PWA (`04_pwa_desktop.jpg`):**
   - Installed via browser app prompt and launched in an independent OS window displaying native `Uninstall` window controls.
   - `localStorage` sliding session kept user `david` authenticated across reloads and standalone relaunches.
2. **Mobile Responsive Layout & Service Worker (`04b_pwa_mobile_emulated.jpg`):**
   - Verified at `360×800` viewport: sidebar collapses cleanly into a top hamburger menu, KPI cards (`Security score`, `Open findings`, `Remediation rate`, `Running scans`) stack vertically with zero horizontal overflow, and the floating Ghost Copilot icon remains accessible without overlapping primary CTAs.
   - DevTools source tree confirmed active `sw.js` service worker and `icon-192.png` manifest assets under `orion1.me/app/`.
3. **Interactive Multi-Row Attack Graph (`05_attack_map.jpg`, `05b_attack_map_hover.jpg`):**
   - Verified 4-stage convergent layout (`Stage 1: Perimeter` → `Stage 2: Multi-Row Footholds` → `Stage 3: Chained Pivots (2+)` → `Stage 4: Target Impacts`) with clean horizontal/vertical spacing and color-coded severity borders.
   - Confirmed instant top-right floating Hover Detail Card (`.map-hover-card`) responsiveness during node hover (`05b_attack_map_hover.jpg`).
---

## 3. Prioritized UI/UX Defect Backlog for Engineering Team

1. **[Medium] Ghost Copilot Arabic RTL & Markdown Rendering (`06_ghost_copilot.jpg`):** Enable a Markdown parser (to render `##` headings cleanly) and apply `dir="auto"` on chat message bubbles so Arabic explanations align right-to-left without scrambling embedded English terms.
2. **[Medium] Cancelled Scan Included in Completed Dossiers (`12_scan_reports_bug.jpg`):** Filter out `Cancelled` scans from the `Completed Dossiers` KPI counter and disable `Open Report / PDF / HTML` buttons when findings are `None`.
3. **[Low] Modal Vertical Overflow on `Add an authorized target` (`01`–`03`):** Slightly reduce vertical padding inside the modal so the `Register target` button is 100% visible without scrolling on `1366×768` / `1440×900` screens.
4. **[Low] Chronological Guardrail in `Scan Diff`:** Display a subtle warning banner if the user selects a newer scan as `Baseline (Scan A)` and an older scan as `Comparison (Scan B)`.
5. **[Low] Dashboard Donut Chart Legend Completeness (`04_pwa_desktop.jpg`):** Include the `Info` severity count (`1`) in the `Risk exposure & triage` breakdown so the category sum (`2+3+5+2+1 = 13`) matches the center total (`13 open findings`).