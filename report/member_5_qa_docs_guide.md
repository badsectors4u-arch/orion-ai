# 🧪 العضو 5: الدليل التنفيذي المحدّث بالكامل — مهندس الجودة، اختبار الأمان، وتوثيق المشروع (QA Lead, Security Auditor & Project Author)
# Member 5: Updated Complete Execution Guide — QA Lead, Security Auditor & Graduation Project Author

> **المسمى الوظيفي**: قائد ضمان الجودة، مدقق الأمان، ومؤلف كتاب مشروع التخرج والعرض التقديمي (QA Lead, Security Auditor & Technical Documentation Author)  
> **النطاق الحصري المملوك**: `tests/`, `app/e2e/`, `docs/`, `postman/`, ومواد العرض التقديمي  
> **البيئة الإنتاجية المباشرة للمراجعة**: `https://orion1.me/` (Landing Page) · `https://orion1.me/app/` (Web & PWA App)  
> **فرع Git المخصص**: `feature/qa-tests-thesis`  
> **تنبيه معماري حاسم**: لا تعدّل كود المنصة الأساسي داخل `app/src/` أو `backend/orion/` أو إعدادات Nginx/PM2؛ مهمتك هي **الاختبار الشامل، القياس المعياري (Benchmarking)، التدقيق الأمني الذاتي، توثيق أطروحة التخرج، وإدارة العرض التقديمي الحي**.

---

## 🌍 البرومبت التأسيسي الموحد (The Updated Foundation Prompt)
> **تعليمات الاستخدام**: انسخ هذا البرومبت كما هو والصقه كأول رسالة لأي نموذج ذكاء اصطناعي يساعدك في اختبارات QA أو كتابة كتاب التخرج أو إعداد الشرائح؛ لأنه يحتوي على المعمارية **الفعلية الحالية** للمنصة بعد التحديثات الأخيرة بالكامل.

```text
You are an AI assistant specialized in software quality assurance (QA), offensive/defensive security auditing, Playwright/Pytest test engineering, and academic graduation project documentation.

## Project Overview:
Project Name: Orion Security Platform (Built by the BadSectors Team — https://orion1.me)
Orion is an autonomous, multi-tenant SaaS cybersecurity assessment and vulnerability discovery platform powered by a 5-phase orchestration pipeline and a Hybrid Universal AI Adapter (Cloud AI, User Custom API Key, and Offline Local AI via Ollama). It runs in web browsers and is installable as a standalone Desktop & Mobile PWA App.

## Verified Current Production Architecture:
- Landing Page & Showcase (`orion-website/`): Static Jinja2-compiled multi-page cybersecurity showcase with `#get-app` Desktop & Mobile PWA promotion and `download.html`.
- Frontend Workspace (`app/src/`): React 19 + Vite 6 + Modular Dark/Light SOC Design System (`styles.css`), SVG Multi-Hop Convergent Attack Chain Map, Network Topology SVG, Interactive Ghost AI Security Copilot Widget, Persistent `localStorage` + sliding JWT session, and PWA Service Worker (`sw.js` + `manifest.webmanifest`).
- Backend API (`backend/orion/`): Python 3.12 + FastAPI + SQLAlchemy 2.0 + PostgreSQL + Celery + Redis + WebSocket live telemetry (`/ws/scans/{id}`).
- Authentication & RBAC Security: Username/Email login, Mandatory 2FA (Google SMTP Email OTP for standard/org users; TOTP Authenticator + WebAuthn/Passkeys + Recovery Codes for Master SuperAdmin `adminbadsectors4u`), JWT tokens with `token_version` revocation and sliding renewal (`POST /api/auth/refresh`), Role-Based Access Control (`admin`, `analyst`, `viewer`), and brute-force lockout protection.
- 5-Phase Scanning & Discovery Engine:
  * Phase 1 (Recon & Discovery): Nmap, Subfinder, HTTPX, WhatWeb, Katana Crawler, GAU, LinkFinder (SPA/JS bundle routes), SecretFinder, Arjun Parameter Discovery.
  * Phase 2 (Vulnerability Assessment): Nuclei, SQLMap, Dalfox (XSS), Playwright Headless DOM-XSS Scanner (including Angular `bypassSecurityTrustHtml` / SPA sinks), JWT Scanner (RS256-to-HS256 key confusion, `alg=none`), CORSy, IDOR Checker, FFUF directory/backup discovery (SPA soft-404 calibration).
  * Phase 3 (AI Deep Hunter): Autonomous multi-turn AI exploit hunter (`AIDeepHunter`) checking GraphQL introspection, Mass Assignment, exposed keys/backups, IDOR, SQLi, XSS. Supports Standard mode (~150s AI hunt) and configurable Advanced Deep Audit (7 to 30 minutes).
  * Phase 4 & 5 (Synthesis, Attack Map & Reports): `GhostAnalyst` executive findings dossier (Threat Analysis, PoC HTTP Evidence, Remediation & Before/After Code, Advisories & CWE/CVSS v3.1), `AttackGraphGenerator` (4-stage convergent multi-hop DAG: Entry -> Footholds -> Combined Pivots -> Distinct Crown Jewel Impacts), HTML/PDF/CSV executive reports, and automatic completion email summaries.
- Credit-Based SaaS Billing & SuperAdmin Control Plane:
  * Dynamic credit deduction instead of fixed daily count: Network Scan (`5` credits), Standard Web+AI (`10` credits), Advanced Deep Audit (`4 base + 3 credits/min` for `7..30` min).
  * 4 Subscription Plans: Free Starter (`100` credits/mo), Pro Pentester (`500` credits/mo), Security Team (`2000` credits/mo), Enterprise Autonomous (`Unlimited`).
  * SuperAdmin Platform Control Plane (`/platform`): 5 interactive management tabs (KPI & Health, Users & Quotas with bonus credit grants, Scan Plans editor, Platform Settings for live pricing/rate-limit/toggles, and Security Audit Logs).

## My Exact Responsibilities as Member 5:
1. Automated Backend Testing (`tests/` with Pytest + FastAPI TestClient + HTTPX MockTransport) covering all 98+ regression and security tests.
2. Automated Browser E2E Verification (`app/e2e/ui.e2e.cjs` with Playwright across Desktop `1440x900` and Mobile `390x844`).
3. Postman / Newman API Collection validation for all live FastAPI routes (`/api/auth/*`, `/api/targets`, `/api/scans`, `/api/findings`, `/api/reports`, `/api/scans/compare`, `/api/threats/breach-check`, `/api/knowledgebase`, `/api/ai/chat`, `/api/platform/*`).
4. OWASP Security Benchmarking against **OWASP Juice Shop** (192 challenges target) & DVWA, calculating Precision/Recall and OWASP Top 10 coverage.
5. Self-Penetration Testing of Orion itself (JWT tampering, SSRF blocking via `scope.py`, Tenant/Org IDOR isolation, Soft-404 bypass, Credit quota enforcement `HTTP 402/429`).
6. Offline AI Verification (Ollama disconnected test), Desktop/Mobile PWA Install Verification, Persistent Session Verification, and Top-Right Hover Multi-Hop Attack Graph UX Audit.
7. Writing the 6-chapter Graduation Thesis Book (`docs/PROJECT_THESIS_BOOK.md`), User Manual (`docs/USER_MANUAL_GUIDE.md`), and API Reference (`docs/API_DOCUMENTATION.md`).
8. Preparing the 25-Slide Defense Presentation, Live Demo Script, and Emergency Fallback Plan.
```

---

## 📂 خريطة الملفات والمسؤوليات المحدّثة للعضو 5 (Member 5 File Tree)

```text
tests/                                        # موجودة بالفعل ومطلوب تشغيلها وتوسيعها
├── conftest.py                               # إعداد قاعدة الاختبار والعزل وبيئة FastAPI
├── helpers.py                                # دوال مساعدة لإنشاء المستخدمين والتوكينات
├── test_auth_rbac.py                         # اختبارات المصادقة وصلاحيات الأدوار (RBAC)
├── test_gate_logic.py                        # اختبارات بوابة تفويض الأهداف والنطاقات
├── test_health.py                            # اختبارات فحص جاهزية الخادم والمفاتيح
├── test_permissions.py                       # مصفوفة الصلاحيات الكاملة (Admin/Analyst/Viewer)
├── test_scans.py & test_scan_logic.py        # منطق خطط الفحص، Nmap XML، حساب النقاط، CSV/HTML
├── test_scope.py                             # حماية SSRF وحجب النطاقات الخاصة (127.0.0.1 / 169.254.169.254)
├── test_targets.py                           # إدارة الأهداف والموافقات وإعادة التفويض
├── test_totp_crypto.py                       # تشفير TOTP RFC-6238 وأكواد الاسترداد
├── test_upgrades.py                          # اختبارات: ETA، الكريديت، SPA Soft-404، JWT Key Confusion، AI Graph متعدد المراحل
├── postman/
│   ├── Orion_API_Collection.json             # مجموعة اختبارات Postman v2.1 لجميع مسارات الـ API الفعلية
│   └── test_environment.json                 # متغيرات البيئة (base_url, email, access_token, target_id, scan_id)
├── security_audit/
│   ├── juice_shop_benchmark_results.json     # نتائج القياس المعياري ضد OWASP Juice Shop
│   ├── owasp_compliance_matrix.md            # مصفوفة تغطية معايير OWASP Top 10 (2021)
│   └── self_security_audit_report.md         # تقرير اختبار الاختراق الذاتي لمنصة Orion
└── ux_audit/
    └── usability_heuristics_report.md        # تدقيق واجهة المستخدم وفق 10 معايير نيلسن + PWA + الخريطة التفاعلية

app/e2e/                                      # اختبارات المتصفح الكاملة (Playwright E2E)
├── mock-server.cjs                           # محاكي السيرفر لسيناريوهات الواجهة الكاملة
└── ui.e2e.cjs                                # +71 فحص مؤتمت على Desktop (1440x900) و Mobile (390x844)

docs/                                         # ملفات التوثيق وكتاب التخرج والمناقشة
├── PROJECT_THESIS_BOOK.md                    # كتاب مشروع التخرج الكامل (6 فصول أكاديمية)
├── USER_MANUAL_GUIDE.md                      # دليل المستخدم ونظام النقاط (Credits) وتثبيت التطبيق PWA
├── API_DOCUMENTATION.md                      # المرجع الرسمي الموثق لكافة نقاط النهاية الفعلية
├── DEMO_SCRIPT_AND_TIMELINE.md               # السيناريو الزمني الدقيق للعرض الحي (12 دقيقة)
├── PRESENTATION_SLIDES_OUTLINE.md            # مخطط الشرائح (25 شريحة تفصيلية)
└── DEMO_FALLBACK_PLAN.md                     # خطة الطوارئ للإنترنت والسيرفر والعرض
```

---

## 🛠️ المكدس التقني الفعلي الموثق للمنصة (Verified Tech Stack)

| الطبقة / الأداة | التقنية والإصدار الفعلي في المشروع | دور العضو 5 في اختبارها وتوثيقها |
|:---|:---|:---|
| **الواجهة الأمامية (Frontend)** | React `19.1.0` + Vite `6.3.5` + Custom CSS SOC Theme + SVG Interactive Graphs | فحص التصميم المتجاوب، الثيم الفاتح/الداكن، الجرافيكال ماب التفاعلية، والـ Ghost Copilot عبر Playwright |
| **تثبيت التطبيق (PWA)** | `manifest.webmanifest` + `sw.js` + `pwa.js` (`192x192` / `512x512` PNG) | اختبار التثبيت بضغطة واحدة من الديسكتوب/الموبايل والتشغيل في نافذة مستقلة |
| **الباك إند (Backend)** | Python `3.12` + FastAPI `0.115.6` + SQLAlchemy `2.0.36` + PostgreSQL + Redis + Celery `5.4.0` | فحص الـ API، قفل الكريديت، السيشن الممتدة، وتقارير Audit Logs عبر Pytest و Postman |
| **المصادقة والأمان** | PyJWT `2.10.1` + BCrypt `4.2.1` + TOTP + Email OTP (SMTP) + WebAuthn + `localStorage` sliding refresh | اختبار 2FA و WebAuthn، ومنع سرقة السيشن أو سقوطها عند التحديث، واختبار IDOR بين المؤسسات |
| **محركات الفحص** | Nmap, Subfinder, HTTPX, WhatWeb, Katana, GAU, LinkFinder, SecretFinder, Arjun, Nuclei, SQLMap, Dalfox, Playwright DOM-XSS, JWT Scanner, CORSy, IDOR, FFUF | قياس الدقة والسرعة ضد **OWASP Juice Shop** و **DVWA** مع التحقق من منع Soft-404 الوهمية |
| **محركات الذكاء الاصطناعي** | Universal AI Adapter (`AIDeepHunter`, `AttackGraphGenerator`, `GhostAnalyst`, `AttackPlanner`, `AIAssistantWidget`) | اختبار التحليل العميق (Standard 150s / Deep 7–30m)، المسارات متعددة المراحل، والأوفلاين عبر Ollama |
| **اختبارات الجودة (QA Stack)** | `pytest 8.3.4` (`98+` tests) + `Playwright 1.49.0` (`72+` E2E checks) + Postman / Newman | تشغيل السويت قبل أي دمج أو نشر والتأكد من صفر أخطاء (`0 failed`) |

---

## 📋 خطة التنفيذ المفصلة خطوة بخطوة + شرح كل تاسك والبرومبتات

---

### المرحلة 1: تشغيل وفهم اختبارات الباك إند (`Pytest`) وإضافة اختبارات الكريديت والميزات الحديثة
* **المدة الزمنية**: اليوم 1 إلى 2
* **الملفات المرتبطة**: `tests/*.py` وعلى رأسها [test_upgrades.py](file:///d:/orion%20app/Orion-ai/tests/test_upgrades.py)
* **شرح مفصل للتاسك**:
  1. المنصة حالياً تحتوي على **98 اختباراً جاهزاً** يغطي:
     - بوابة الموافقة على الأهداف ومنع SSRF (`test_scope.py`, `test_gate_logic.py`).
     - صلاحيات الأدوار RBAC وتشفيرات TOTP (`test_permissions.py`, `test_totp_crypto.py`).
     - حساب الكريديت المتغير (`5` شبكة / `10` ويب قياسي / `4 + 3*minutes` للعميق من `7` إلى `30` دقيقة)، وحظر الفحص عند نفاد الرصيد (`402`/`429`)، ومنح البونص (`bonus-credits`).
     - فلترة المسارات الوهمية في مواقع SPA (مثل Soft-404 في Angular)، واكتشاف `JWT RS256 -> HS256 Key Confusion`، و`GraphQL Introspection` و`Mass Assignment`.
     - توليد الـ `AttackGraphGenerator` لمسارات متعددة المراحل تتحد فيها ثغرتان لإنتاج ثغرة/تصعيد ثالث نحو `Database & PII Theft` أو `Admin Account Takeover` أو `Full Server & Root Access`.
  2. **مهمتك التنفيذية**:
     - تشغيل الاختبارات الفعلية والتأكد من نجاحها كلها:
       ```bash
       cd backend
       pytest -v ../tests
       ```
     - إضافة اختبارات وظيفية إضافية تخص **تجديد الجلسة (`POST /api/auth/refresh`)**، **مقارنة الفحوصات (`GET /api/scans/compare`)**، و**فاحص التسريبات (`POST /api/threats/breach-check`)**.

**🤖 البرومبت الجاهز للتنفيذ والمساعدة (انسخه كما هو):**
```text
I am Member 5 (QA Lead) on the Orion Security Platform. We already have a pytest suite in tests/ (test_upgrades.py, test_scope.py, test_gate_logic.py, test_scan_logic.py, etc.).

Please help me write an extra regression module tests/test_qa_extensions.py using FastAPI TestClient / httpx that validates:
1. Credit System Edge Cases:
   - Free starter user receives 100 monthly credits.
   - Launching standard web scan costs 10 credits; launching a 7-minute Advanced Deep Audit costs 25 credits (4 + 3*7); launching a 30-minute audit costs 94 credits (4 + 3*30).
   - Once remaining credits drop below the scan cost, POST /api/scans must reject cleanly (HTTP 402/429) without starting Celery tasks.
   - SuperAdmin POST /api/platform/members/{user_id}/bonus-credits restores quota immediately.
2. Sliding Session Persistence:
   - Logging in via POST /api/auth/login + OTP returns a JWT access_token.
   - Calling POST /api/auth/refresh with a valid access token returns a fresh bearer token and preserves user claims & token_version.
   - Calling /api/auth/refresh without Authorization header returns HTTP 401.
3. Scan Diff Validation:
   - Comparing two scans from the SAME target via GET /api/scans/compare?scan_a=...&scan_b=... returns resolved_vulnerabilities, new_vulnerabilities, persistent_vulnerabilities, and security_score_improvement.
   - Comparing scans across DIFFERENT targets or tenants returns HTTP 400/404.
4. Tenant Isolation (IDOR Audit):
   - User from Organization B attempting GET /api/scans/{org_a_scan_id}, GET /api/findings/{org_a_finding_id}, or GET /api/reports/{org_a_scan_id}/html gets HTTP 404.
```

---

### المرحلة 2: اختبارات المتصفح الكاملة (`Playwright E2E`) وتجربة المستخدم + تطبيق PWA
* **المدة الزمنية**: اليوم 3 إلى 5
* **الملفات المرتبطة**: `app/e2e/ui.e2e.cjs`, `app/e2e/mock-server.cjs`, `tests/ux_audit/usability_heuristics_report.md`
* **شرح مفصل للتاسك**:
  1. المنصة تضم اختبار Playwright E2E متكاملاً يختبر الواجهة على **سطح المكتب (`1440x900`)** و**الموبايل (`390x844`)** (72+ نقطة فحص).
  2. **ما يجب عليك اختباره وتوثيقه بلقطات الشاشة (Screenshots)**:
     - **استمرارية تسجيل الدخول (Persistent Session)**: إثبات تخزين `orion.token` في `localStorage` وبقاء الجلسة نشطة عند عمل Reload أو فتح تبويب جديد أو بعد إعادة تشغيل السيرفر (لا يُخرج المستخدم إلا بالضغط على Sign out أو انتهاء الصلاحية أو HTTP 401 فعلي).
     - **الخريطة التفاعلية المطوّرة (`AttackGraphView.jsx`)**:
       - التأكد أن العُقد مصفوفة بشكل مصغّر ومنظم على **عدة صفوف متباعدة أفقياً ورأسياً** بدون التصاق أو رص عمودي طويل.
       - التحقق من **بطاقة التفاصيل الطافية أعلى اليمين (`.map-hover-card`)** عند تمرير الماوس (Hover) فوق أي مربع ثغرة، وعرض الشروط المسبقة (`Requires`) والنتائج (`Leads To`) عند النقر في `Step Inspector`.
     - **تثبيت التطبيق PWA + الترويج في الموقع التعريفي**:
       - فحص زر وأيقونة **"Install Orion App"** في الشريط العلوي (`Topbar`) والموبايل، وفتح `/app/?install=1` من قسم `#get-app` في صفحة الهبوط `https://orion1.me/` وصفحة `download.html`.
       - تثبيت التطبيق عبر Chrome/Edge وتشغيله كنافذة تطبيق مستقلة (`display: standalone`) مع بقاء الجلسة محفوظة بداخله.
     - **تقرير تدقيق نيلسن (Nielsen's 10 Heuristics)**: فحص الشاشات الـ 14 الجديدة (من ضمنها `PlatformManagement` ذو الـ 5 تبويبات، `UpgradeModal` لباقات الكريديت، `NewScan` بشريط `7-30` دقيقة، `AIAssistantWidget` الشبح التفاعلي، و`FindingDetail` ذي الأقسام الأربعة).

**🤖 البرومبت الجاهز للتدقيق وكتابة التقرير (انسخه كما هو):**
```text
I am Member 5 conducting a full UX & PWA Audit for the modern Orion Security Platform (`https://orion1.me` and `/app/`).
Notice how Orion actually works now:
1. Landing Page (`orion-website`): Includes Hero CTA, `#get-app` "Install Orion as a Desktop or Mobile App" showcase, `features.html` (19 engines), `pricing.html` (credit plans), `download.html` (Desktop & Mobile App tab + Docker + Ollama), and `docs.html`.
2. Dashboard & SOC + Scans & AI Pipeline: Shows credit balance, 5-phase live progress, custom 7-30 min Deep Audit slider with dynamic credit pricing (`4 + 3*min`), and automatic email summary alerts.
3. Interactive Multi-Hop Attack Graph (`AttackGraphView.jsx`): Displays compact color-coded pill nodes arranged in staggered multi-row stages (Entry -> Multi-Row Footholds -> Convergent Pivots -> Distinct Crown Jewel Impacts) with a top-right floating Hover Detail Card and bottom Step Inspector.
4. Finding Dossier: Structured sections (Threat Analysis, Proof of Concept, Remediation & Code, Advisories & CWE + CVSS v3.1 vector chips).
5. Interactive Living Ghost Copilot (`AIAssistantWidget`), Persistent `localStorage` sliding session, and SuperAdmin 5-Tab Platform Control Plane.
6. PWA Desktop & Mobile Install (`manifest.webmanifest`, `sw.js`, Install Modal via topbar icon or `/app/?install=1`).

Generate `tests/ux_audit/usability_heuristics_report.md` evaluating ALL screens against Nielsen's 10 Usability Heuristics, plus a dedicated section verifying:
- Running `cd app && npm run build && npm run test:e2e` and capturing desktop & mobile screenshots.
- Desktop & Android/iOS PWA standalone installation checklist.
- Hover responsiveness and spacing clarity verification on the Multi-Row Attack Graph.
```

---

### المرحلة 3: مجموعة اختبارات `Postman / Newman` لكافة نقاط النهاية الفعلية
* **المدة الزمنية**: اليوم 6 إلى 8
* **الملفات المستهدفة**: `tests/postman/Orion_API_Collection.json`, `tests/postman/test_environment.json`
* **شرح مفصل للتاسك**:
  - في النسخة القديمة من الدليل كان هناك مسارات افتراضية غير متطابقة مع السيرفر؛ الآن تم تحديث المسارات **لتطابق FastAPI الحقيقي 100%**:
    - **المصادقة والسيشن**:
      - `POST /api/auth/register` &rarr; يُرجع `mfa_required: true` + `mfa_token` (تأكيد بالإيميل OTP).
      - `POST /api/auth/login` (يدعم `account` سواء بريد إلكتروني أو `username` + `password`).
      - `POST /api/auth/mfa/email-otp` أو `POST /api/auth/mfa/totp` أو `POST /api/auth/mfa/webauthn/begin` &rarr; استلام `access_token`.
      - `GET /api/auth/me` &rarr; استعراض بيانات المستخدم والخطة ورصيد الكريديت الإضافي.
      - `POST /api/auth/refresh` &rarr; تجديد التوكن تلقائياً والحفاظ على استمرار الجلسة.
    - **الأهداف وبوابة التفويض**:
      - `POST /api/targets` (`kind: "web"|"network"`, `value`, `i_am_authorized: true`).
      - `POST /api/targets/check-scope` + `POST /api/targets/{target_id}/approve` (للأدمن).
    - **دورة الفحص والكريديت**:
      - `POST /api/scans` (`kind`, `target_id`, `mode: "standard"|"advanced"`, `duration_minutes: 7..30`) &larr; خصم الكريديت والتحقق من `402/429` عند نفاد النقاط!
      - `POST /api/scans/{scan_id}/approve` &larr; اعتماد خطة الفحص لبدء التنفيذ.
      - `GET /api/scans` و `GET /api/scans/{scan_id}` و `GET /api/scans/{scan_id}/findings`.
    - **التقارير والمقارنة والذكاء والتهديدات**:
      - `GET /api/reports/{scan_id}/html`, `GET /api/reports/{scan_id}/csv`, `GET /api/scans/{scan_id}/pdf`.
      - `GET /api/scans/compare?scan_a={id1}&scan_b={id2}`.
      - `POST /api/threats/breach-check`.
      - `GET /api/knowledgebase` و `GET /api/knowledgebase/{article_id}`.
      - `POST /api/ai/chat`.
    - **لوحة مالك المنصة (SuperAdmin Control Plane)**:
      - `GET /api/platform/plans`, `GET /api/platform/my-subscription`, `GET/PUT /api/platform/settings`, `POST /api/platform/members/{user_id}/bonus-credits`, `GET /api/platform/audit-logs`.

**🤖 البرومبت الجاهز لبناء مجموعة Postman (انسخه كما هو):**
```text
I am building a Postman v2.1 API test collection (`tests/postman/Orion_API_Collection.json`) and environment (`tests/postman/test_environment.json`) for the Orion Security Platform matching the ACTUAL FastAPI endpoints:

1. Health & Policy:
   - GET {{base_url}}/api/platform/public-policy -> expect 200
   - GET {{base_url}}/api/platform/plans -> expect 200 and verify 4 credit-based plans (free, starter, pro, enterprise)
2. Auth & Sliding Session:
   - POST {{base_url}}/api/auth/login with { "account": "{{test_account}}", "password": "{{test_password}}" } -> save {{mfa_token}}
   - POST {{base_url}}/api/auth/mfa/email-otp or /api/auth/mfa/totp -> save {{access_token}}
   - GET {{base_url}}/api/auth/me (Bearer {{access_token}}) -> expect 200
   - GET {{base_url}}/api/auth/me (No token) -> expect 401
   - POST {{base_url}}/api/auth/refresh (Bearer {{access_token}}) -> expect 200 + fresh access_token
3. Target Scope & SSRF Blocking:
   - POST {{base_url}}/api/targets with { "kind": "web", "value": "http://127.0.0.1", "i_am_authorized": true } -> expect 400/422 SSRF rejection
   - POST {{base_url}}/api/targets with authorized web domain -> expect 201 + save {{target_id}}
4. Credit-Powered Scan Lifecycle:
   - GET {{base_url}}/api/platform/my-subscription -> record credits_remaining
   - POST {{base_url}}/api/scans with { "target_id": "{{target_id}}", "mode": "advanced", "duration_minutes": 10 } -> expect 201 + save {{scan_id}}
   - POST {{base_url}}/api/scans/{{scan_id}}/approve -> expect 200
   - Verify credits deducted correctly (4 + 3*10 = 34 credits)
5. Reports, Diff, Threats, KB & Copilot:
   - GET {{base_url}}/api/scans/{{scan_id}} -> verify `attack_graph` has multi-stage `nodes` and `edges`
   - GET {{base_url}}/api/reports/{{scan_id}}/html -> expect 200 + HTML content
   - GET {{base_url}}/api/scans/{{scan_id}}/pdf -> expect 200 + `%PDF-` signature
   - GET {{base_url}}/api/scans/compare?scan_a={{scan_id_1}}&scan_b={{scan_id_2}} -> expect 200
   - POST {{base_url}}/api/threats/breach-check -> expect 200
   - GET {{base_url}}/api/knowledgebase -> expect 200
   - POST {{base_url}}/api/ai/chat -> expect 200

Include `pm.test(...)` JavaScript assertions for status codes, response time, and JSON structure matching our production API. Also include instructions to run via `newman run`.
```

---

### المرحلة 4: القياس المعياري للأمان ضد `OWASP Juice Shop` و `DVWA` + اختبار الاختراق الذاتي
* **المدة الزمنية**: اليوم 9 إلى 11
* **الملفات المستهدفة**: `tests/security_audit/juice_shop_benchmark_results.json`, `tests/security_audit/owasp_compliance_matrix.md`, `tests/security_audit/self_security_audit_report.md`
* **شرح مفصل للتاسك**:
  1. **القياس المعياري ضد تطبيقات حقيقية مليئة بالثغرات (OWASP Juice Shop ~192 challenge + DVWA)**:
     - تقييم أداء المنصة في الوضع العادي (Standard ~150s) مقابل الوضع المتقدم العميق (Advanced Deep Audit `7–30` دقيقة).
     - فحص قدرة أدوات المنصة الحديثة (`LinkFinder`, `SecretFinder`, `Playwright DOM-XSS`, `JWT RS256->HS256 Key Confusion`, `SQLMap`, `Dalfox`, `FFUF`, `AIDeepHunter`) على اكتشاف الثغرات الصعبة في تطبيقات SPA الحديثة (مثل كشف مسارات `/encryptionkeys/jwt.pub`, `/ftp`, `/graphql`, و`DomSanitizer` XSS و`SQLi` و`IDOR`) مع قياس:
       $$\text{Precision} = \frac{TP}{TP + FP}, \qquad \text{Recall} = \frac{TP}{TP + FN}$$
     - مقارنة التحقق العملي من منع الإنذارات الكاذبة (**SPA Soft-404 Calibration**): التأكد أن Orion لا يُبلغ عن ملفات غير موجودة لمجرد أن خادم SPA يعيد HTML بحالة `200 OK`.
  2. **اختبار الاختراق الذاتي لمنصة Orion نفسها (Self-Penetration Test)**:
     - اختبار حقن SQL في نماذج الدخول والبحث.
     - اختبار التلاعب بـ JWT (تغيير `alg=none`، التلاعب بـ `org_id` أو `role`، واستخدام توكن بعد تغيير كلمة المرور `token_version`).
     - اختبار ثغرة IDOR عبر محاولة وصول حساب في مؤسسة A لفحوصات وتقارير وملفات مؤسسة B.
     - اختبار فرض القيود على الأهداف الخاصة (`127.0.0.1`, `169.254.169.254` AWS Metadata, `localhost`).
     - اختبار فرض نظام الكريديت وحدود المحاولات الفاشلة (`Lockout`).
     - اختبار حقن معادلات CSV Injection في تصدير تقارير CSV.

**🤖 البرومبت الجاهز للتحليل وإعداد مصفوفة الأمان (انسخه كما هو):**
```text
I am Member 5 conducting the Security Benchmarking & Self-Penetration Audit of the Orion Security Platform.

Create two detailed markdown/JSON deliverables:
1. `tests/security_audit/owasp_compliance_matrix.md` + `tests/security_audit/juice_shop_benchmark_results.json`:
   - Evaluate Orion's 19-engine pipeline + AIDeepHunter (comparing Standard 150s vs. 15-min & 30-min Advanced Deep Audit) against OWASP Juice Shop (~192 challenges) and DVWA across all OWASP Top 10 (2021) categories (A01 through A10).
   - Explicitly record both detected high-complexity flaws (JWT RS256->HS256 Key Confusion, Angular DomSanitizer DOM XSS, SQLi on /rest/products/search, IDOR Baskets, Exposed /ftp & /encryptionkeys backups, GraphQL Introspection, Mass Assignment role escalation) AND honestly analyze which business-logic / steganography / multi-step puzzle challenges remain outside automated DAST scope (for academic rigor!).
   - Provide formulas & documented tables for Precision, Recall, False Positive Rate after Soft-404 filtering, and Attack Graph convergence accuracy.

2. `tests/security_audit/self_security_audit_report.md`:
   - Structured penetration testing checklist performed directly against Orion:
     * SQL Injection & Parameter Tampering
     * JWT Signature, `token_version` Revocation & MFA Bypass Attempts
     * Cross-Tenant IDOR (`/api/scans/{id}`, `/api/findings/{id}`, `/api/reports/{id}/html`)
     * SSRF Protection against `127.0.0.1`, `169.254.169.254`, private CIDRs
     * Stored XSS in Target Notes & Scan Names & HTML Report Escaping
     * CSV Formula Injection Defense (`=`, `+`, `-`, `@` prefix sanitization)
     * API Key Masking in AI Settings & SuperAdmin Audit Log Integrity
   - Include: Test ID, Vector, Payload/Method, Expected Control, Actual Observed Behavior, Severity, Pass/Fail Status.
```

---

### المرحلة 5: اختبار الذكاء الاصطناعي الأوفلاين (Ollama) واستمرارية السيشن وتثبيت التطبيق (PWA)
* **المدة الزمنية**: اليوم 12 إلى 13
* **الملفات المستهدفة**: `tests/functional/test_local_ai_offline.md` / `.py`, وأدلة المصادقة
* **شرح مفصل للتاسك**:
  - **اختبار عمل الذكاء الاصطناعي أوفلاين بالكامل (Air-Gapped Ollama)**:
    - فتح إعدادات AI Config من الحساب والتحويل إلى `Local Ollama` مع تحديد عنوان النموذج المحلي (مثل `deepseek-r1` أو `llama3`).
    - فصل الاتصال بالإنترنت وتشغيل فحص لهدف محلي (`DVWA` أو `Juice Shop` في Docker المحلي) وإثبات أن كل من `AttackPlanner` و `GhostAnalyst` و `AttackGraphGenerator` و `AIAssistantWidget` تعمل بنجاح وتُنتج خريطة هجوم سببية وتقريراً كاملاً دون إرسال بايت واحد خارجياً.
  - **اختبار تثبيت تطبيق الديسكتوب والموبايل (PWA Checklist)**:
    - التحقق من استجابة `/app/manifest.webmanifest` و `/app/sw.js` وأيقونات التطبيق.
    - اختبار زر **"Install Orion App"** في النافبار واختبار الدخول عبر رابط الهبوط `/app/?install=1`.
    - التحقق على Windows/macOS (Chrome/Edge) و Android و iOS Safari وتوثيق تشغيل التطبيق في نافذة مستقلة مع احتفاظه بجلسة تسجيل الدخول عبر `localStorage`.

---

### المرحلة 6: تأليف كتاب مشروع التخرج الأكاديمي الشامل (`docs/PROJECT_THESIS_BOOK.md`)
* **المدة الزمنية**: اليوم 14 إلى 18
* **الملف المستهدف**: `docs/PROJECT_THESIS_BOOK.md` (+ `docs/USER_MANUAL_GUIDE.md` و `docs/API_DOCUMENTATION.md`)
* **شرح مفصل للتاسك**:
  - تحديث كتاب التخرج ليعكس القيمة الهندسية والبحثية الحقيقية للمنصة الحالية، مقسماً إلى **6 فصول أكاديمية متكاملة**:
    - **Chapter 1: Introduction** (المشكلة، تعقيد أدوات الاختبار التقليدية، الحاجة لدمج 19 أداة مع ذكاء اصطناعي أوفلاين/سحابي، الأهداف، النطاق، منهجية Agile).
    - **Chapter 2: Literature Review** (مقارنة محدثة بين Nessus, Burp Suite Pro, OWASP ZAP, Nuclei/Snyk, و **Orion**: تسعير مرن بالكريديت، محرك AI Deep Hunter قابل لضبط الوقت `7-30` دقيقة، مسارات هجوم سببية متعددة القفزات، تطبيق PWA ديسكتوب/موبايل، دعم Ollama الأوفلاين، ميزة Diff، فحص التسريبات، ومرجع OWASP مع **+15 مرجع أكاديمي**).
    - **Chapter 3: System Architecture & Design** (رسم المعمارية الكاملة `Browser/PWA -> Nginx -> FastAPI -> Celery Workers -> 19 Scanners + Playwright + Universal AI Adapter -> PostgreSQL/Redis`، نموذج قاعدة البيانات ERD شاملاً جداول `User`, `Organization`, `Target`, `Scan`, `Vulnerability`, `Asset`, `PlatformSetting`, `SubscriptionPlan`, `AuditLog`، وتصميم الأمان: MFA 2FA / TOTP / Passkeys + Sliding JWT + DataMasker قبل إرسال البيانات للذكاء الاصطناعي).
    - **Chapter 4: Implementation Details** (تفاصيل الخوارزميات الفعلية: معالجة Soft-404 لتطبيقات SPA، تحدي الحقن العميق `AIDeepHunter`، بناء الـ Convergent Causal Attack Graph `Entry -> Footholds -> Combined Pivots -> Distinct Crown Jewels`، نموذج التسعير بالكريديت `4 + 3*min`، محرك المقارنة Scan Diff، مولّد التقارير HTML/PDF/CSV، والـ Ghost Copilot التفاعلي).
    - **Chapter 5: Testing, Benchmarking & Results** (نتائج الـ 98+ اختبار `pytest`، والـ 72+ اختبار `Playwright E2E`، ونتائج الفحص المعياري ضد **OWASP Juice Shop** و **DVWA** مع جداول Precision / Recall، وإثبات اختبارات الاختراق الذاتي وحماية SSRF/IDOR/CSV، وتقييم نيلسن العشري ونتائج تثبيت PWA).
    - **Chapter 6: Conclusion & Future Work** (الخلاصة، التحديات مثل تحديات المنطق التجاري المعقدة والذكاء الاصطناعي في البيئات الضخمة، والتوصيات المستقبلية كالمسح المجدول التلقائي وتوسيع التكامل مع CI/CD).

**🤖 البرومبت الجاهز لصياغة الكتاب الأكاديمي (انسخه كما هو):**
```text
I am writing the official graduation project thesis book (`docs/PROJECT_THESIS_BOOK.md`) for "Orion Security Platform" (Computer Science / Cybersecurity Senior Graduation Project).

Write a comprehensive, publication-grade 6-chapter academic thesis in formal English using numbered sections (1.1, 1.2, ...) and APA citations [1]..[20]. Ensure 100% technical accuracy matching our real implemented architecture:
- Architecture: React 19 + Vite 6 + PWA (Desktop & Mobile App) + Custom SOC UI -> Nginx -> FastAPI (Python 3.12) + PostgreSQL + Redis + Celery -> 19 Security Engines (Nmap, Katana, LinkFinder, SecretFinder, Arjun, Nuclei, SQLMap, Dalfox, Playwright Headless DOM-XSS, JWT Key-Confusion, CORSy, IDOR, FFUF with SPA Soft-404 Calibration) -> Hybrid Universal AI Adapter (`AIDeepHunter`, `AttackGraphGenerator`, `GhostAnalyst`, `AIAssistantWidget` supporting Cloud AI, Custom Keys, and Air-Gapped Ollama).
- Key Innovations to Emphasize Deeply in Chapters 3 & 4:
  1. Credit-Based Elastic Billing & Configurable Deep Audit Window (7-30 min aggressive AI hunting scaled as `4 + 3*minutes` credits).
  2. Multi-Hop Convergent Causal Attack Graph (`Entry -> Footholds -> 2+ Vuln Combined Pivots -> Separated Data/Account/Root Crown Jewels`) rendered with staggered multi-row spacing and instant top-right hover inspection.
  3. DataMasker Privacy Layer + Air-Gapped Local Ollama inference.
  4. Defense-in-depth platform security: Mandatory 2FA (Email OTP / TOTP / WebAuthn Passkeys), token_version revocation, SSRF CIDR blocking, Cross-Tenant IDOR isolation, CSV injection prevention, and SuperAdmin 5-Tab Control Plane.
- Chapter 5 MUST cite exact concrete metrics from our test suites (`98+` Pytest suite, `72+` Playwright E2E Desktop+Mobile checks, OWASP Juice Shop / DVWA benchmark precision & recall methodology, and PWA installation verification).
```

---

### المرحلة 7: التخطيط للمناقشة الحية، شرائح العرض التقديمي، وخطة الطوارئ (Defense & Live Demo)
* **المدة الزمنية**: اليوم 19 إلى 21
* **الملفات المستهدفة**: `docs/DEMO_SCRIPT_AND_TIMELINE.md`, `docs/PRESENTATION_SLIDES_OUTLINE.md`, `docs/DEMO_FALLBACK_PLAN.md`
* **شرح مفصل لتسلسل المناقشة الحية المحدّث (12 دقيقة أمام اللجنة):**

| التوقيت | المحور والمسؤول المقترح | ما يتم عرضه عملياً على الشاشة |
|:---|:---|:---|
| **0:00 – 2:00** | **المقدمة والمشكلة والمعمارية** (العضو 5) | عرض Landing Page على `https://orion1.me/` وشرح الفجوة في أدوات الفحص التقليدية ثم عرض مخطط المعمارية ذي الـ 5 مراحل والذكاء الاصطناعي الهجين. |
| **2:00 – 3:30** | **النموذج التجاري وتثبيت التطبيق PWA** (العضو 1) | عرض قسم `#get-app` و`download.html` والضغط على **Install App** وفتح Orion **كتطبيق ديسكتوب/موبايل مستقل**، واستعراض استمرارية تسجيل الدخول ونظام الـ **Credits** والـ 4 باقات. |
| **3:30 – 6:00** | **إطلاق فحص حي متقدم على هدف حقيقي** (العضو 2 + 3) | اختيار هدف مفوّض &larr; تحديد وضع **Advanced Deep Audit (7–30 دقيقة)** وحساب التكلفة الحية بالكريديت &larr; متابعة شريط الـ 5 مراحل الحي (`Phase 1 Recon` حتى `AIDeepHunter`) وذكر وصول ملخص النتائج بالبريد تلقائياً. |
| **6:00 – 8:00** | **نقطة الإبهار: الخريطة السببية والشبح والذكاء الأوفلاين** (العضو 3) | استعراض صفحة التقرير: تبويب **AI Attack Chain Map** وإظهار كيف تندمج ثغرتان في Pivot للوصول إلى **Data Theft** أو **Root Access** مع التمرير (Hover) لعرض البطاقة الفورية أعلى اليمين، ثم سؤال **الشبح التفاعلي (Ghost Copilot)** وإثبات وضع **Offline Ollama**. |
| **8:00 – 9:30** | **تفاصيل الثغرات + المقارنة + التهديدات + الـ PDF** | فتح ملف الثغرة (`Threat Analysis`, `PoC`, `Remediation Code`, `CWE/CVSS`)، تصدير التقرير التنفيذي المنسق `PDF/HTML`، واستعراض `Scan Diff` وفاحص التسريبات `Breach Check` وموسوعة `OWASP KB`. |
| **9:30 – 10:30** | **لوحة تحكم المالك (SuperAdmin Control Plane)** (العضو 4) | استعراض إدارة الأعضاء، منح بونص كريديت فوري، تعديل تسعيرة الدقيقة من `Platform Settings`، وتدقيق `Audit Logs`. |
| **10:30 – 12:00** | **نتائج الاختبارات والقياس الأمني والخاتمة** (العضو 5) | عرض نتائج **98 Pytest + 72 Playwright E2E** ونتائج الفحص القياسي على **OWASP Juice Shop / DVWA** وتقرير الاختراق الذاتي والأسئلة. |

**🤖 البرومبت الجاهز لبناء ملفات العرض والطوارئ (انسخه كما هو):**
```text
Generate three polished deliverables for the Orion Security Platform graduation defense committee:
1. `docs/DEMO_SCRIPT_AND_TIMELINE.md`: Exact minute-by-minute 12-minute live script following the updated flow above (Landing `#get-app` -> Desktop PWA app launch with persistent login -> 7-30 min Credit-based Deep Audit -> Multi-Row Convergent Causal Attack Graph with Top-Right Hover Card -> Living Ghost AI Copilot -> Offline Ollama demo -> Structured HTML/PDF Report -> SuperAdmin 5-Tab Control Plane -> QA 98 Pytest + 72 E2E Proof), including anticipated committee Q&A and crisp answers.
2. `docs/PRESENTATION_SLIDES_OUTLINE.md`: Complete 25-slide outline with Slide Title, Visual Layout Description, Speaker Notes, and Time Budget.
3. `docs/DEMO_FALLBACK_PLAN.md`: Bulletproof contingency playbook (Live VPS `https://orion1.me`, Local Docker fallback, Offline Ollama fallback showcasing privacy feature, Pre-seeded historical scans with pre-exported HTML/PDF reports, Pre-recorded walkthrough video) plus a Pre-Defense Verification Checklist.
```

---

## 🛡️ القواعد الذهبية لمنع أي تعارض مع باقي الفريق (Zero-Conflict Golden Rules)

1. **الالتزام الصارم بحدود الملكية**: اختباراتك ومستنداتك تعيش داخل `tests/`, `app/e2e/`, `docs/`, `postman/`. لا تعدل منطق الأعمال داخل `app/src/` أو `backend/orion/` دون تنسيق مع المسؤول المختص.
2. **صاحب قرار الدمج النهائي (Release Gatekeeper)**: لا يتم اعتماد أي تحديث أو نسخة للرفع أو العرض أمام اللجنة قبل نجاح `pytest`, `npm run build && npm run test:e2e`, وفحص الاستقرار المباشر بنسبة **100%**.
3. **التوثيق القائم على الأدلة الفعلية (Evidence-Driven Thesis)**: كل رقم تكتبه في الفصل الخامس من الكتاب (عدد الاختبارات الناجحة، لقطات الشاشة Desktop & Mobile، نسب الدقة ضد Juice Shop/DVWA) يجب أن يكون مستخرجاً من تشغيل فعلي موثق.
4. **عزل التعديلات في Git**: كافة ملفات التوثيق والتجارب الإضافية تُرفع عبر فرع `feature/qa-tests-thesis`.

---

## 🏆 معايير الاعتماد النهائي للمنصة قبل المناقشة (Final Release Checklist)

- [ ] نجاح جميع اختبارات الباك إند (`pytest`: `98+` اختبارات حالياً) بنسبة **100%**.
- [ ] نجاح جميع اختبارات الواجهة والاستجابة (`Playwright E2E`: `72+` فحصاً على سطح المكتب `1440x900` والموبايل `390x844`) مع صفر أخطاء Console.
- [ ] اجتياز مجموعة اختبارات `Postman / Newman` لكافة المسارات الإنتاجية ونظام خصم الكريديت والتجديد التلقائي للسيشن `/api/auth/refresh`.
- [ ] توثيق نتائج الفحص القياسي على **OWASP Juice Shop** و **DVWA** ومصفوفة **OWASP Top 10** في `tests/security_audit/`.
- [ ] التحقق من خلو Orion نفسها من ثغرات SQLi، IDOR بين المؤسسات، SSRF، وتزوير JWT، وحقن CSV.
- [ ] التحقق الميداني من بقاء تسجيل الدخول محفوظاً بعد تحديث السيرفر أو إعادة تحميل المتصفح أو فتح تطبيق الـ PWA.
- [ ] التحقق البصري من تباعد بطاقات **الجرافيكال ماب** على عدة صفوف وظهور بطاقة التفاصيل فورياً عند التمرير (Hover) أعلى اليمين.
- [ ] إثبات عمل الذكاء الاصطناعي المحلي عبر **Ollama** بعد فصل الإنترنت وتوليد خريطة الهجوم وتلخيص النتائج محلياً.
- [ ] تثبيت التطبيق بنجاح على نظام تشغيل سطح مكتب وموبايل عبر رابط الموقع `#get-app` أو `/app/?install=1`.
- [ ] اكتمال الفصول الستة لكتاب التخرج (`PROJECT_THESIS_BOOK.md`) وملفات العرض الـ 25 شريحة وخطة الطوارئ وإجراء بروفة كاملة ناجحة.

---

*هذا الدليل محدّث ليعكس البنية الفعلية الكاملة لمنصة Orion الحالية — اتبعه خطوة بخطوة لتقديم منظومة اختبارات وأطروحة ومناقشة تخرج احترافية بأعلى مستوى ممكن!*
