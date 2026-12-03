<div dir="rtl">

# الدليل الشامل لمنصة Orion AI Security
## مرجع المذاكرة والعرض التقديمي الكامل

تم تنسيق هذا الدليل بحيث يكون الكلام العربي واضحاً وبسيطاً مع استخدام المصطلحات الإنجليزية المتعارف عليها في مجال الأمن السيبراني (بدلاً من الترجمة الحرفية الصعبة)، وبحيث لا تتداخل الكلمات الإنجليزية مع العربي داخل السطر الواحد.

> **النسخة المنسقة للمتصفح والطباعة PDF:** تحتوي نسخة الويب التالية على نفس كل التفاصيل والـ 35 سؤالاً بالكامل مع اتجاه عربي سليم وعزل كامل لكل مصطلح إنجليزي:
> [ORION_PRESENTATION_STUDY_GUIDE.html](file:///d:/orion%20app/Orion-ai/ORION_PRESENTATION_STUDY_GUIDE.html)

---

## القسم الأول: ما هي منصة Orion؟ ولمن هي موجّهة؟

### الفكرة والوظيفة الأساسية
منصة Orion هي نظام متكامل ومؤتمت لفحص الثغرات الأمنية وإدارة سطح الهجوم (`Attack Surface Management`)، وتجمع في مكان واحد أربع وظائف رئيسية:

1. **فحص الشبكات والبنية التحتية (`Network Scanning`)**
   - الوظيفة: اكتشاف الأجهزة المتصلة، والـ `Open Ports`، والخدمات العاملة وإصداراتها، وتحديد نوع كل جهاز ونظام تشغيله، ثم رسم خريطة تفاعلية للشبكة (`Network Map`).
2. **فحص تطبيقات الويب العميق بالذكاء الاصطناعي (`5-Phase AI Web Pentesting`)**
   - الوظيفة: تنفيذ فحص من 5 مراحل متكاملة يبدأ بالـ `Reconnaissance`، ثم الـ `Crawling & Discovery` واكتشاف الروابط والملفات المخفية، ثم فحص الـ `HTTP Headers` والشهادات، ثم صيد الثغرات المتخصصة مع عميل ذكاء اصطناعي باحث مستقل (`AI Deep Hunter`)، وينتهي ببناء خريطة مسارات الهجوم (`Attack Graph`).
3. **بوابة التفويض القانوني (`Authorization Gate`)**
   - الوظيفة: منع فحص أي موقع أو شبكة إلا بعد تسجيل الهدف، وتوقيع إقرار التفويض القانوني (`Attestation`)، واعتماده من الأدمن، وتحديد تاريخ انتهاء للصلاحية.
4. **استخبارات التهديدات والتقارير (`Threat Intel & Reports`)**
   - الوظيفة: فحص تسريبات الإيميلات (`Breach Check`)، وقاعدة معرفة `OWASP / CWE` للمطورين، ومقارنة الفحوصات مع الزمن (`Scan Diff`)، ومساعد ذكاء اصطناعي (`AI Security Copilot`)، وتصدير تقارير تنفيذية (`PDF / HTML / CSV`).

### لمن المنصة موجّهة؟

- **فرق الأمن السيبراني (`SOC / Red & Blue Teams`)**
  - الفائدة: أتمتة جمع المعلومات والفحص الأولي، وربط الثغرات ببعضها في سلاسل هجوم (`Attack Chains`)، ومتابعة حالة كل ثغرة من لحظة اكتشافها حتى إغلاقها.
- **مختبرو الاختراق (`Penetration Testers`)**
  - الفائدة: توفير الوقت عبر الـ `Deep Crawling` والفحص المتقدم (`Advanced Mode`) الذي يختار فيه المختبر مدة من 7 إلى 30 دقيقة لرفع حدة الفحص وزيادة وقت الـ `AI Deep Hunter`.
- **المطورون وفرق التشغيل (`Developers & DevSecOps`)**
  - الفائدة: اكتشاف الأخطاء الأمنية مبكراً، والحصول على أمثلة `Vulnerable Code` مقابل `Remediation Code` وخطوات الإصلاح، ومقارنة نتائج الفحص قبل التعديل وبعده.
- **الشركات والمؤسسات (`Multi-Tenant SaaS`)**
  - الفائدة: عزل بيانات كل شركة عن الأخرى عبر `org_id`، وتوزيع الصلاحيات (`RBAC`)، وحفظ `Audit Log` كامل لكل حركة في النظام، وإدارة الباقات ورصيد الـ `Credits`.

---

## القسم الثاني: التكنولوجيا المستخدمة وعزل الحاويات

تعمل المنصة عبر تقنيات حديثة مفصولة في حاويات Docker لتضمن السرعة والأمان.

### الواجهة الأمامية (`Frontend App`)
- التقنيات:
  ```text
  React 19.1 | Vite 6.3 | CSS Design Tokens (styles.css) | Geist & Geist Mono | PWA | WebAuthn | Playwright 1.49
  ```
- الدور: تقديم لوحة التحكم، والـ Dark/Light Theme، وخرائط الشبكة ومسارات الهجوم، وتثبيت المنصة كـ Desktop/Mobile App عبر `PWA`، والدخول بالبصمة والـ `Passkeys`.

### الموقع التعريفي وصفحة التحميل (`Marketing Site`)
- التقنيات:
  ```text
  HTML5 | CSS3 | JavaScript | orion-3d.js | Python Static Builder (build.py)
  ```
- الدور: موقع تعريفي منفصل يشرح المزايا والباقات ويوفر صفحة تحميل التطبيق.

### الخادم الخلفي (`Backend API`)
- التقنيات:
  ```text
  Python 3.12 | FastAPI 0.115.6 | Uvicorn 0.34 | Pydantic 2.10.4 | HTTPX 0.28.1
  ```
- الدور: استقبال طلبات الـ `REST API` والـ `WebSocket`، والتحقق من الصلاحيات والـ `Rate Limiting`، وتشغيل خدمات التحليل والذكاء الاصطناعي.

### طابور المهام والزمن الحقيقي (`Queue & Real-Time`)
- التقنيات:
  ```text
  Celery 5.4.0 | Redis 6.1.0
  ```
- الدور: تشغيل الفحوصات الطويلة في الخلفية بدون تجميد السيرفر، ونشر نسبة التقدم لحظياً، وتحديد معدل الطلبات.

### قاعدة البيانات (`Database`)
- التقنيات:
  ```text
  PostgreSQL 15 | SQLAlchemy 2.0.36 | psycopg2-binary (SQLite للـ Tests فقط)
  ```
- الدور: تخزين كل بيانات النظام، الأهداف، الفحوصات، الثغرات، الأصول، الباقات، وسجلات التدقيق.

### الأمان والتشفير وتصدير التقارير
- التقنيات:
  ```text
  bcrypt 4.2.1 (+ SHA-256) | PyJWT 2.10.1 (HS256) | cryptography 43.0.3 (Fernet) | webauthn | ReportLab | Google SMTP | Nginx
  ```
- الدور: عمل Hash لكلمات المرور، إصدار الـ `JWT`، تشفير مفاتيح الـ AI وأسرار الـ `TOTP` في القاعدة، وتوليد تقارير `PDF` داكنة احترافية.

### عزل الحاويات في ملف التشغيل (`docker-compose.yml`)
- حاوية `nginx` على شبكة `frontend`: تخدم واجهة React وتمرر طلبات `/api/` للباك إند.
- حاوية `api`: تعمل بنظام ملفات للقراءة فقط (`read_only: true`) ومسقط عنها كل صلاحيات اللينكس (`cap_drop: [ALL]`).
- حاوية `scanner`: تشغّل عامل الخلفية (`celery worker -Q scans --concurrency=2`) بصلاحيات شبكة محدودة فقط (`NET_RAW, NET_ADMIN`) وبيئة نظيفة خالية من أسرار السيرفر.
- حاويتا `postgres` و `redis`: داخل شبكة `backend` المغلقة (`internal: true`) ومربوطتان محلياً فقط على `127.0.0.1`.

---

## القسم الثالث: كيف تعمل قاعدة البيانات؟ (`14` جدولاً)

تعمل القاعدة بنظام `Multi-Tenancy` في ملف `backend/orion/models/__init__.py`، حيث يرتبط كل سجل حساس بـ `org_id` لمنع أي مؤسسة من رؤية بيانات مؤسسة أخرى.

1. **`organizations`**: حفظ اسم ومعرف كل مؤسسة.
2. **`users`**: حفظ البريد والاسم و`password_hash`، والدور (`admin | analyst | viewer`)، و`token_version` لإلغاء كل الجلسات عند الحاجة، و`failed_attempts / locked_until` للحماية من التخمين، ونوع الباقة و`bonus_credits` وإعدادات الـ AI المشفرة.
3. **جداول الـ `MFA / 2FA`**:
   - `mfa_totp`: مفتاح `TOTP` مشفر + `last_used_step` لمنع إعادة استخدام نفس الكود مرتين.
   - `webauthn_credentials`: يحفظ `credential_id` و `public_key` للـ `Passkeys` والبصمة (البصمة لا تغادر جهاز المستخدم أبداً).
   - `mfa_challenges`: تحديات مؤقتة بوقت انتهاء (`expires_at`) أثناء الدخول.
   - `mfa_recovery_codes`: أكواد طوارئ مخزنة كـ Hash للاستخدام مرة واحدة.
4. **`targets`**: تسجيل الأهداف (`network` أو `web`)، نوع النطاق (`private` أو `public`)، الحالة (`pending | approved | rejected | revoked`)، نص الـ `attestation_text`، و`expires_at`.
5. **`scans`**: سجل كل فحص، الحالة (`awaiting_approval | queued | running | success | failed | cancelled`)، نسبة `progress`، `current_step`، خطة الفحص `plan`، تكلفة `credits_used`، `score`، `risk_score`، `finding_counts`، ونتائج `attack_graph` و `ai_analysis` و `attack_chains`.
6. **`findings` و `finding_sightings` (نظام الـ Fingerprinting)**:
   - تحسب المنصة بصمة فريدة لكل ثغرة لمنع تكرارها عند إعادة فحص نفس الموقع:
     ```text
     fingerprint = sha256(org_id | asset | port | rule_key)
     ```
   - عند تكرار الثغرة يتحدث `last_seen` فقط وترتبط بالفحص الجديد عبر `finding_sightings`؛ وإذا أُغلقت (`solved`) ثم ظهرت مجدداً في فحص جديد يُعاد فتحها (`Reopened`) تلقائياً.
7. **`vulnerabilities`**: التقرير المفصل ذو الـ 4 أقسام لكل ثغرة داخل الفحص مع `cve_id` و `cvss_score` و `remediation_steps`.
8. **`assets`**: جرد الأجهزة المكتشفة في الشبكة (`ip, hostname, device_type, os, mac, vendor, open_ports`).
9. **`knowledgebase_articles`**: مقالات `OWASP Top 10` و `CWE` بأمثلة `vulnerable_code` مقابل `remediation_code`.
10. **`subscription_plans` و `platform_settings`**: خطط الأسعار وميزانية الكريديت الشهرية، وإعدادات المنصة العالمية للـ SuperAdmin.
11. **`audit_log`**: تسجيل كل حدث حساس مع `user_id, action, detail, ip, created_at`.

---

## القسم الرابع: حركة البيانات والكريديت وباقات الاشتراك

### مخطط رحلة الفحص من البداية للنهاية

```text
[1] React UI --(HTTPS + Authorization Bearer JWT)--> [Nginx Reverse Proxy]
                                                              |
[2] FastAPI API <---------------------------------------------+
      |-- يفحص RBAC + Rate Limit + Authorization Gate + رصيد Credits
      |-- يحفظ Scan في PostgreSQL
      |-- يرسل مهمة الفحص إلى طابور Redis عبر Celery
      v
[3] Celery Worker Container (execute_scan)
      |-- يعيد فحص التفويض القانوني (Double-Check Gate)
      |-- يشغّل Nmap للشبكة أو ScanOrchestrator ذو 5 مراحل للويب
      |-- يمرر أي بيانات على DataMasker قبل إرسالها للـ AI السحابي
      |-- يحدّث progress و current_step في القاعدة كل مرحلة
      |-- يحفظ Findings المدمجة و Security Score و Attack Graph
      |-- يرسل إيميل بانتهاء الفحص عبر Google SMTP
      ^
      |
[4] WebSocket (/api/ws/scans/{scan_id}) <-- يقرأ الحالة كل ثانية ويرسلها مباشرة لـ React UI
```

### تفاصيل مهمة في التواصل والكريديت
- **أمان الـ `WebSocket` (`ws.py`)**: لا يُرسل الـ JWT في رابط الـ URL أبداً؛ يُفتح الاتصال ثم يرسل التوكن في أول رسالة JSON خلال 5 ثوانٍ ويعاد التحقق منه كل 5 ثوانٍ.
- **بوابة التفويض المزدوجة (`gate.py`)**: تفحص التفويض مرتين؛ مرة لحظة طلب الفحص في الـ API، ومرة ثانية داخل الـ Worker قبل لمس الشبكة.
- **حساب الكريديت (`plan.py`)**:
  - `Network Scan`: 5 كريديت.
  - `Standard Web Scan` (حوالي 4 دقائق): 10 كريديت.
  - `Advanced Web Scan` (من 7 إلى 30 دقيقة): تحسب التكلفة بالمعادلة:
    ```text
    Credits = 4 + (minutes * 3)
    ```
    (من 25 كريديت عند 7 دقائق إلى 94 كريديت عند 30 دقيقة). كل دقيقة زيادة ترفع معامل الـ `aggression` وعمق الـ `Crawl` وزمن الـ `AI Deep Hunter`.
- **الباقات الأربع**:
  - `Free Starter`: مجاني / 100 كريديت شهرياً (حد أقصى 7 دقائق في الـ Advanced).
  - `Pro Pentester` (`starter`): 49 دولار شهرياً / 500 كريديت (حتى 15 دقيقة).
  - `Security Team` (`pro`): 149 دولار شهرياً / 2000 كريديت (حتى 30 دقيقة + أولوية).
  - `Enterprise Autonomous`: 499 دولار شهرياً / كريديت غير محدود (حتى 30 دقيقة + مراقبة الدارك ويب).

---

## القسم الخامس: شرح كل أداة من أدوات الفحص بالتفصيل (`19` أداة)

تعمل المنصة بأسلوب `Hybrid CLI + Native Python Fallback`: تستدعي الأداة الأصلية الشهيرة إذا كانت مثبتة على السيرفر، وفي نفس الوقت تملك محرك Python أصلي بديل مدمج يضمن نجاح الفحص بدقة في جميع الحالات.

### المرحلة الأولى: الاستطلاع (`Phase 1: Reconnaissance — 5% to 17%`)
1. **`HttpxScanner` (فحص السيرفر وتحديد التكنولوجي `Tech Stack`)**
   - الوظيفة: استخراج البصمة التقنية الكاملة (`TechFingerprint`: السيرفر، لغات وأطر البرمجة، الـ `CDN`، ونسخة الـ `TLS`).
   - كيف تعمل: تشغل `httpx -tech-detect` أو المحرك المدمج (`_detect_stack`) الذي يحلل ترويسات الـ HTTP (`Server, X-Powered-By, X-Generator, Via`)، والكوكيز (`PHPSESSID, JSESSIONID, laravel_session, csrftoken, connect.sid`)، وأكواد الصفحة و`<meta name="generator">` لكشف `Nginx, Apache, Cloudflare, Vercel, Next.js, React, Vue, Angular, WordPress, Shopify, Django, Laravel, FastAPI, Swagger, Stripe`، وتعرضها في تاب `Tech Stack` وفي ملخص التقرير.
   - ماذا تخرج: كائن `TechFingerprint` مع الـ `Response Headers` وتنبيه كشف إصدار السيرفر.
   - مثال سريع: تكتشف أن الهدف يعمل بـ `Nginx 1.24` خلف `Cloudflare` ومبني بـ `Next.js` و `React` و `Express`.
2. **`WhatWebScanner` (كشف الـ `CMS` والأطر البرمجية)**
   - الوظيفة: تحديد نوع نظام إدارة المحتوى (`CMS`) أو الـ Framework.
   - كيف تعمل: تحلل الترويسات ومسارات الكود ومؤشرات الأنظمة مثل `WordPress, Drupal, Joomla, Shopify`.
   - ماذا تخرج: كائن `CMSInfo` (اسم النظام، الإصدار، الـ `Plugins`).
   - مثال سريع: ترصد أن الموقع مبني على `WordPress 6.4` مع إضافة `WooCommerce`.
3. **`SubfinderScanner` (اكتشاف الـ `Subdomains`)**
   - الوظيفة: توسيع سطح الهجوم واكتشاف النطاقات الفرعية.
   - كيف تعمل: تشغل `subfinder` أو تستعلم من `crt.sh` ثم تفحص كل Subdomain لمعرفة الحيّ والشغال منها (`Live Subdomains`).
   - ماذا تخرج: قائمة الـ `Live Subdomains` وتقرير استطلاع بتوسع سطح الهجوم.
   - مثال سريع: تجد نطاقات مثل `api.site.com` و `staging.site.com` وتتحقق أنها ترد فعلياً.
4. **`_phase1_footprint_enrichment` (فحص ملفات البصمة الأولية)**
   - الوظيفة: تجميع مسارات مبدئية للزحف (`Seed Paths`) قبل تشغيل الـ Crawler.
   - كيف يعمل: يفحص `HTTP OPTIONS` وملفات `robots.txt, sitemap.xml, .well-known/security.txt, package.json, swagger.json`.
   - ماذا يخرج: قائمة `Seed Paths` تُدمج في أولويات الزحف بالمرحلة الثانية.
   - مثال سريع: تقرأ من `robots.txt` مساراً مثل `/admin-portal/` فتضيفه لأولويات الفحص.

### المرحلة الثانية: الاكتشاف والزحف وتحليل الجافاسكريبت (`Phase 2: Discovery — 17% to 42%`)
5. **`KatanaCrawler` (الـ `Web Crawler / Spider`)**
   - الوظيفة: اكتشاف جميع صفحات الموقع، الـ `Forms`، وملفات الـ `JavaScript`.
   - كيف يعمل: يشغل `katana` أو زاحف Python، كما يفتح متصفح `Chromium` حقيقي عبر `Playwright` لتطبيقات الـ `SPA` ويفحص ملفات `OpenAPI / Swagger`.
   - ماذا يخرج: قوائم `crawled_urls` و `forms` و `js_files`.
   - مثال سريع: يفتح `Chromium` فيلتقط ملف `main.js` ونموذج بحث `/search?q=`.
6. **`GauFetcher` (أرشيف الروابط التاريخي)**
   - الوظيفة: جلب روابط قديمة ومعاملات منسية ما زالت قد تعمل في الخلفية.
   - كيف يعمل: يشغل `gau / waybackurls` أو يستعلم من `Wayback Machine CDX API`.
   - ماذا يخرج: قائمة `archived_urls`.
   - مثال سريع: يعثر في أرشيف `Wayback` على رابط قديم مثل `/legacy/export.php?id=5`.
7. **`LinkFinderScanner` (استخراج الـ `Endpoints` من الجافاسكريبت)**
   - الوظيفة: قراءة كود الواجهة الأمامية لاكتشاف روابط الـ Backend المخفية.
   - كيف يعمل: يفكك ملفات الـ `JS` بتعبيرات `Regex` لاستخراج مسارات مثل `/api/, /rest/, /graphql/`.
   - ماذا يخرج: قائمة `js_endpoints` لتوجيه أدوات الصيد.
   - مثال سريع: يستخرج من `main.js` مسارات خفية مثل `/rest/user/login` و `/rest/basket/1`.
8. **`SecretFinderScanner` (كشف الـ `Secrets` المسربة في الـ JS)**
   - الوظيفة: البحث عن مفاتيح سرية منسية داخل كود الـ Frontend.
   - كيف يعمل: يطابق حزم الـ `JS` مع أنماط مفاتيح `AWS, Google/Firebase, Stripe, GitHub, Slack, JWT`.
   - ماذا يخرج: ثغرات `Critical / High` وتمرير أي `JWT` مكتشف لأدوات المرحلة الرابعة.
   - مثال سريع: يصيد مفتاحاً منسياً يبدأ بـ `AKIA...` أو `sk_live_...` ويبلغ عنه فوراً.
9. **`ArjunScanner` (كشف الـ `Hidden Parameters`)**
   - الوظيفة: اكتشاف معاملات الاستعلام غير الظاهرة في الروابط.
   - كيف يعمل: يختبر أشهر 30 معاملاً مخفياً مثل `debug, admin, redirect, file, id, cmd, token` ويرصد تغير الاستجابة.
   - ماذا يخرج: خريطة `hidden_params` لتوسيع أهداف الحقن.
   - مثال سريع: يكتشف أن صفحة `/profile` تقبل معاملاً سرياً اسمه `?debug=1` يغيّر الرد.

### المرحلة الثالثة: الفحص الأساسي (`Phase 3: Core Scanners — 42% to 55%`)
10. **`HeadersAnalyzer` (فحص الـ `Security Headers`)**
    - الوظيفة: التحقق من وجود ترويسات الحماية القياسية في المتصفح.
    - كيف يعمل: يفحص ردود السيرفر (مع تتبع آمن للتحويلات لمنع `SSRF`) بحثاً عن `HSTS, CSP, X-Frame-Options, nosniff, Referrer-Policy`.
    - ماذا يخرج: ثغرات نقص الـ `Security Headers` وكيفية إضافتها.
    - مثال سريع: يرصد غياب `Content-Security-Policy` و `X-Frame-Options` القابلين لـ `Clickjacking`.
11. **`SSLChecker` (فحص شهادة `SSL/TLS`)**
    - الوظيفة: التأكد من سلامة شهادة التشفير وبروتوكول الاتصال.
    - كيف يعمل: يتصل مباشرة عبر `SSL` ويقرأ الشهادة الثنائية (`DER`) للتحقق من الانتهاء والإصدار.
    - ماذا يخرج: ثغرات الشهادات المنتهية أو البروتوكولات الضعيفة.
    - مثال سريع: يكشف أن شهادة الموقع منتهية الصلاحية أو تدعم `TLS 1.0` الضعيف.
12. **`NmapScanner` (فحص الشبكة والـ `Open Ports`)**
    - الوظيفة: كشف المنافذ المفتوحة والخدمات العاملة ونظام التشغيل.
    - كيف يعمل: يشغل `nmap -sV` وسكربتات `NSE` (`default,smb-vuln-ms17-010`) ويقرأ الـ `XML`، أو يشغل `TCP Socket Scanner` بلغة Python كبديل.
    - ماذا يخرج: المنافذ المفتوحة، تنبيهات الخدمات الخطرة (`FTP:21, Telnet:23, SMB:445, RDP:3389`)، وثغرات `NSE` برقم `CVE` و `CVSS`.
    - مثال سريع: يكتشف `Telnet Port 23` مفتوحاً كـ Critical أو منفذ `445` مصاباً بـ `MS17-010`.

### المرحلة الرابعة: صيد الثغرات المتخصصة (`Phase 4: Vulnerability Hunting — 55% to 88%`)
13. **`FfufScanner` (فحص المسارات الحساسة والـ `LFI`)**
    - الوظيفة: كشف الملفات والمجلدات السرية المنسية على الخادم وثغرات قراءة الملفات.
    - كيف يعمل: يشغل `ffuf` أو مخمن Python على مسارات خطرة مثل `.env, .git/HEAD, backup.sql, jwt.pub, support/logs, /metrics`.
    - ماذا يخرج: ثغرات تسريب الملفات الحساسة والنسخ الاحتياطية و`Path Traversal`.
    - مثال سريع: يجد ملف `/.env` أو `/backup.sql` متاحاً للتحميل العام برمز `200 OK`.
14. **`CorsyScanner` (فحص إعدادات `CORS`)**
    - الوظيفة: التأكد من أن الواجهات البرمجية لا تسمح لمواقع غريبة بقراءة بيانات المستخدمين.
    - كيف يعمل: يرسل `Origin` مزيفاً (`https://attacker-domain.com` أو `null`) ويفحص انعكاسه مع السماح بالـ `Credentials`.
    - ماذا يخرج: ثغرات قابلية سرقة بيانات الجلسة عبر مواقع خبيثة.
    - مثال سريع: يرسل `Origin: https://attacker-domain.com` فيرد السيرفر بقبوله مع السماح بالكوكيز.
15. **`SqlmapScanner` (فحص حقن قواعد البيانات `SQLi`)**
    - الوظيفة: اكتشاف `SQLi` في الروابط والـ `Forms` ونقاط الـ `JSON Login`.
    - كيف يعمل: يختبر أولاً نقاط تسجيل الدخول `JSON` لاكتشاف `Auth Bypass` واستخراج أي `JWT`، ثم يفحص المعاملات بالـ `Error-based` و `Boolean Differential` عبر 24 توقيع خطأ (`MySQL, MSSQL, Postgres, Oracle, SQLite`) ويشغّل `sqlmap` عند توفره.
    - ماذا يخرج: ثغرات `SQLi` حرجة وتمرير التوكن المكتشف للأدوات التالية.
    - مثال سريع: يرسل `{"email": "' OR 1=1--"}` إلى `/rest/user/login` فيدخل كمدير ويحصل على `JWT` بسكور `10.0`.
16. **`JwtScanner` (فحص أمان الـ `JWT Tokens`)**
    - الوظيفة: فحص توكنات الجلسة ضد التزوير وكسر التوقيع.
    - كيف يعمل: يختبر قبول `alg: none` على مسارات محمية (`whoami, basket, wallet`)، ويخمن المفاتيح الضعيفة لـ `HMAC`، ويفحص غياب `exp`.
    - ماذا يخرج: ثغرات التوقيع المفقود والمفاتيح الضعيفة وتزوير الصلاحيات.
    - مثال سريع: يزوّر التوكن ليصبح `alg: none` ويرسله إلى `/rest/user/whoami` فيقبله السيرفر.
17. **`IdorChecker` (كشف ثغرات `IDOR / BOLA`)**
    - الوظيفة: التأكد من عدم إمكانية وصول مستخدم لبيانات مستخدم آخر بتغيير الـ ID.
    - كيف يعمل: يستبعد الكتالوجات العامة (`/products`)، ويبدّل الأرقام التسلسلية في الروابط مع التحقق من تسرب حقول حساسة مثل `email, password, iban, totpsecret`.
    - ماذا يخرج: ثغرات كسر التحكم في الوصول (`Broken Object Level Authorization`).
    - مثال سريع: يغيّر `/rest/basket/1` إلى `/rest/basket/2` فيقرأ سلة وبيانات مستخدم آخر.
18. **`DalfoxScanner` (فحص `Reflected XSS` و `DOM XSS`)**
    - الوظيفة: كشف ثغرات تنفيذ كود الجافاسكريبت داخل متصفح الضحية.
    - كيف يعمل: يشغل `dalfox` أو محرك انعكاس Python، كما يشغل متصفح `Playwright` الحقيقي لزيارة صفحات الـ `SPA` ورصد دوال الحقن غير الآمنة داخل الـ `DOM`.
    - ماذا يخرج: ثغرات `XSS` المنعكسة وداخل واجهة المتصفح مع الـ Payload المؤكد.
    - مثال سريع: يرصد انعكاس `<svg onload=alert(1)>` أو استخدام دالة `bypassSecurityTrustHtml` في الواجهة.
19. **`NucleiScanner` (فحص الـ `CVEs` والإعدادات الخاطئة)**
    - الوظيفة: فحص مئات الثغرات المعروفة عالمياً ونقاط التشخيص المكشوفة.
    - كيف يعمل: يشغل قوالب `nuclei` حسب التقنيات المكتشفة، أو يفحص مسارات خطرة شهيرة مثل `trace.axd` و `elmah.axd` ولوحات الإدارة المكشوفة.
    - ماذا يخرج: ثغرات الإعدادات المكشوفة والـ `CVEs` العالمية.
    - مثال سريع: يكشف `/trace.axd` مفتوحاً للجميع مسجلاً كـ `CVE-2007-0038` بدرجة `7.5 High`.

---

## القسم السادس: أدوار الذكاء الاصطناعي في كل مرحلة بالتفصيل (`7` أدوار)

### البنية المشتركة للذكاء الاصطناعي
- **`UniversalAIAdapter` (`backend/orion/ai/universal_ai_adapter.py`)**: يوحد الاتصال بين `Groq Cloud`، أو مفتاح العميل الخاص `BYOK` (`OpenAI / DeepSeek / OpenRouter`)، أو `Ollama` المحلي، مع تجربة سلسلة `fallback_models` تلقائياً.
- **كيف يعمل `DataMasker` (`backend/orion/ai/data_masker.py`)؟**
  1. **عزل كل فحص (`create_fresh()`)**: ينشئ محرك الفحص نسخة جديدة تماماً من `DataMasker` لكل فحص (`ScanOrchestrator`) لمنع تداخل بيانات أي عميل أو مهمة Celery أخرى.
  2. **تسجيل الهدف مسبقاً (`add_known()`)**: يسجل `hostname` و `URL` الخاص بالهدف، وعند التنظيف (`mask_text()`) يرتب القيم المسجلة **من الأطول للأقصر** حتى يستبدل الرابط الكامل قبل اسم الدومين المختصر.
  3. **كشف الأنماط بالـ Regex**: يطابق تلقائياً `ipv4_pattern` و `ipv6_pattern` و `email_pattern`، ويستبدل كل قيمة فريدة برمز متسلسل ثابت داخل الفحص مثل `[REDACTED-HOST-1]` و `[REDACTED-IP-2]` و `[REDACTED-EMAIL-3]` (بنفس الرمز عند تكرار القيمة لكي لا يتشتت الـ AI).
  4. **الاسترجاع الداخلي (`unmask_text()`)**: بعد رجوع رد الـ AI، يعيد `DataMasker` القيم الأصلية محلياً في الذاكرة عبر قاموس `placeholder_to_original` قبل حفظ التقرير في القاعدة.

### كيف يعمل `SSRF Guard` (`backend/orion/core/ssrf_guard.py`)؟
تحمي هذه الطبقة الموحدة كلاً من طلبات `HTTPX` و متصفح `Playwright` و الـ `Webhooks` من اختراق الشبكة الداخلية عبر 5 حواجز متتالية:
1. **فحص البنية والـ URL (`_parse_and_check_literal`)**: يسمح فقط ببروتوكولي `http` و `https` ويرفض أي `username:password@` مدمجة في الرابط.
2. **قائمة أسماء الخدمات الداخلية المحظورة (`INTERNAL_SERVICE_HOSTS`)**: يمنع فوراً أي اتصال بـ `localhost`, `host.docker.internal`, `metadata.google.internal`, `kubernetes.default`, وأسماء حاويات المنصة (`postgres`, `redis`, `api`, `nginx`, `scanner`).
3. **الحظر الدائم لنطاقات IP الخطرة (`_is_never_allowed_ip`)**: حتى لو سُمح بفحص شبكة داخلية مفوّضة (`allow_private=True`)، يظل محظوراً للأبد أي عنوان `Loopback` (`127.0.0.0/8`), `Link-Local / Cloud Metadata` (`169.254.169.254`), `Multicast`, `Reserved`, `IPv4-mapped IPv6`, ونطاق **`CGNAT (100.64.0.0/10)`**.
4. **فحص `DNS` قبل الاتصال (`validate_outbound_url` / `async_validate_outbound_url`)**: يحل اسم الدومين عبر `socket.getaddrinfo` (بمهلة `DNS_TIMEOUT_SECONDS = 3.0`) ويتأكد من أن كل الـ IPs العائدة آمنة لمنع خدعة `DNS Rebinding`.
5. **اعتراض التحويلات ومتصفح Playwright (`sync_ssrf_event_hooks`, `async_ssrf_event_hooks`, `install_playwright_ssrf_route`)**: يربط Hook على كل طلب صادر داخل `httpx` وداخل `page.route("**/*")` في `Playwright`، بحيث لو أعاد الهدف تحويل `HTTP 302` أو `iframe` إلى `127.0.0.1` أو `169.254.169.254` يُقطع الطلب فوراً قبل الخروج.

### الأدوار السبعة بالتفصيل
1. **`ReconAnalyzer` — في المرحلة 1 (`Decision Point #1`)**:
   - يقرأ بصمة السيرفر والـ `CMS` والـ `Subdomains` والـ `Headers`.
   - يحدد وسوم الفحص (`nuclei_tags`)، وهل يوجد `JWT`، ويرتب أولويات مسارات الزحف (`priority_paths`) — وله بديل قواعد ثابت (`Rule-based Fallback`) عند انقطاع الـ AI.
2. **`AttackPlanner` — في المرحلة 2 (`Decision Point #2`)**:
   - يقرأ الروابط المزحوفة والمؤرشفة، الـ `Forms`، الـ `JS Endpoints`، والـ `Hidden Params`.
   - يفرز أفضل الأهداف لكل أداة (`sqlmap_targets`, `xss_targets`, `idor_targets`, `ffuf_targets`, `corsy_targets`) ويقرر أي أداة يمكن تخطيها (`skip_tools`) لتسريع الفحص.
3. **`AIDeepHunter` — في المرحلة 4.5 (`Autonomous Hunting Agent`)**:
   - عميل هجومي يعمل بميزانية زمنية (حتى 150 ثانية في الـ `Standard` وحتى 1400 ثانية في الـ `Advanced`).
   - ينفذ 6 نواقل متقدمة: حقن المعاملات والـ JSON (`SQLi / LFI / XSS`)، تزييف ترويسات البروكسي (`Header Spoofing`)، الـ `Stack Trace`، `Deep IDOR`، حقن `NoSQL / SSTI / XXE`، `Open Redirect / SSRF`، فحص `Auth Hygiene` و `GraphQL / Mass Assignment`، ثم **Vector 6 (`_ai_assisted_hypothesis_loop`)** حيث يصيغ الـ AI فرضيات هجوم مخصصة لمنطق الموقع ويختبرها بنفسه ضد السيرفر!
4. **`GhostAnalyst` — في المرحلة 5 (`Decision Point #3`)**:
   - يدمج الثغرات المكررة (`Deduplication`)، يغني كل ثغرة بـ `CVSS` و `CWE` وتنسيق التقرير ذي الـ 4 أقسام، يركّب سلاسل الهجوم (`AttackChain`)، ويحسب الملخص التنفيذي والـ `risk_score`.
5. **`AttackGraphGenerator` — في المرحلة 5 (`Convergent DAG`)**:
   - يبني الرسم البياني الموجه من 4 مراحل سببية: `Entry` (نقطة الدخول) ← `Foothold` (الثغرات المكتشفة) ← `Pivot` (تلاقي ثغرتين فأكثر لتوليد تصعيد جديد) ← `Impact` (الأهداف النهائية المنفصلة مثل سرقة الداتابيز أو السيطرة على الأدمن).
6. **`AI Security Copilot` (`analyst.py` — ما بعد الفحص)**:
   - شات بوت ثنائي اللغة (`POST /api/ai/chat`) مربوط بسياق الفحص الحقيقي يشرح الثغرات ويكتب كود الإصلاح العملي، مع `Offline Fallback` إذا تعطل الاتصال.
7. **`Breach Intelligence Analyzer` (`breach_service.py`)**:
   - يحلل تسريبات الإيميل لتحديد مصدر التسريب (`Infostealer` أم `Combo List` أم تسريب موقع طرف ثالث) ودرجة الخطورة وخطوات الحماية الفورية.

---

## القسم السابع: كيف يُحسب السكور و `CVSS`؟ وهل نبحث في `NVD`؟

### هل تحضر المنصة سكور `CVSS` من قاعدة `NVD` العالمية؟
**الإجابة الدقيقة والحقيقية من الكود:**
المنصة **لا تتصل بواجهة `NVD API` (`nvd.nist.gov`) عبر الإنترنت وقت الفحص**، بل تعتمد على **3 طبقات محلية سريعة ومضمونة** لتعيين درجة `CVSS v3.1` ومتجهه بدون أن يتوقف الفحص بسبب قيود الشبكة أو حدود طلبات `NVD`:
1. **الدرجة المباشرة من الأداة أو الكاشف:** مثل سكربتات `Nmap NSE` التي تقرأ عنصر `cvss` من الـ XML مباشرة، أو قوالب `Nuclei`، أو الفاحصات المدمجة (`10.0` لتجاوز الدخول بـ `SQLi`، `9.8` لحقن الخطأ، `9.4` لـ `SSTI`، `9.1` لتسريب `.env`، `8.6` لـ `IDOR/LFI`، `8.2` لـ `XXE` و `Header Bypass`، `7.5/6.1` لـ `XSS`).
2. **التعيين المرجعي حسب الشدة والسياق:** عبر `GhostAnalyst._enrich_finding()` و `ToolInterface.severity_to_cvss()` عند غياب الرقم (`Critical`: 9.8/9.1، `High`: 8.6/7.5، `Medium`: 6.5/5.4، `Low`: 3.7، `Info`: 2.0) مع ربطها بتصنيف `CWE`.
3. **توليد `CVSS:3.1 Vector String`:** توليد سلسلة المتجه القياسية المطابقة لدرجة الشدة مثل `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`.

### مستويات السكور الثلاثة
- **`Security Score (0–100)` في `scoring.py`**: معادلة ثابتة على الثغرات بحالة `open` فقط:
  `max(0, 100 - (15*Critical + 8*High + 3*Medium + 1*Low))` (مع قاعدة `bump()` لرفع الخطورة درجة في الخدمات الشبكية المكشوفة على الإنترنت).
- **`Scan Risk Score (0–100)` في `GhostAnalyst`**: تقدير CISO AI أو المعادلة البديلة `min(100, 2 * sum(10*C + 7*H + 4*M + 1*L))` + مكافأة `+10` لسلسلة هجوم Critical أو `+5` لسلسلة High.
- **`CVSS v3.1 (0.0–10.0)` وعامل التعقيد `AC`**:
  - `AV` (ناقل الهجوم): `N` إنترنت عن بُعد، `A` شبكة محلية، `L` محلي، `P` مادي.
  - `AC` (`Attack Complexity` — عامل التعقيد): `L` تعقيد منخفض (سهلة التكرار بلا شروط نادرة ← **يرفع السكور**)، `H` تعقيد مرتفع (شروط صعبة أو توقيت نادر ← **يخفض السكور**).
  - `PR` (الصلاحيات): `N` بدون دخول، `L` مستخدم عادي، `H` أدمن.
  - `UI` (تفاعل الضحية): `N` بدون ضحية، `R` يتطلب ضغط الضحية على رابط.
  - `S` (النطاق): `U` نفس النظام، `C` يمتد لمكون آخر.
  - `C / I / A`: التأثير على السرية (`Confidentiality`) والسلامة (`Integrity`) والتوافر (`Availability`).

---

## القسم الثامن: جميع الـ `APIs` الداخلية والخدمات الخارجية

### الـ `APIs` الداخلية (`backend/orion/api/routes/`)
```text
setup.py         -> GET /api/setup/status | POST /api/setup
auth.py          -> POST /api/auth/login, /register, /refresh, /ai-settings, /change-password | GET /me
auth_mfa.py      -> POST /api/auth/mfa/email-otp, /email-otp/resend, /totp, /recovery, /webauthn/begin, /webauthn/complete
mfa.py           -> GET /api/mfa/status | POST /totp/begin, /totp/confirm, /webauthn/register/* | DELETE /webauthn/{id}
users.py         -> GET/POST /api/users | PATCH /{id} | POST /{id}/reset-password, /reset-mfa
targets.py       -> GET/POST /api/targets | POST /check-scope | POST /{id}/approve|reject|revoke|reauthorize
scans.py         -> POST /api/scans, /{id}/approve, /{id}/cancel | GET /api/scans, /{id}, /{id}/findings
ws.py            -> WS /api/ws/scans/{scan_id}
dashboard.py     -> GET /api/dashboard, /api/alerts, /api/settings/ai
findings.py      -> GET /api/findings/targets, /api/findings, /{id} | PATCH /{id}
assets.py        -> GET /api/assets
netmap.py        -> GET /api/netmap, /api/netmap/{scan_id}
diff.py          -> GET /api/diff/compare
reports.py       -> GET /api/reports/{scan_id}/html, /csv
pdf_export.py    -> GET /api/reports/{scan_id}/pdf
audit.py         -> GET /api/audit
ai_router.py     -> POST /api/ai/chat
breaches.py      -> POST /api/threats/breach-check
knowledgebase.py -> GET /api/knowledgebase, /{article_id}
platform.py      -> /api/platform/public-policy, /settings, /my-subscription, /stats, /members/*, /plans/*, /audit-logs, /settings/test-email, /settings/test-webhook
health           -> GET /api/health
```

### الخدمات الخارجية المتكاملة
- **AI Providers**: `Groq` (`api.groq.com/openai/v1`), `OpenAI / DeepSeek / OpenRouter` (`BYOK`), و `Ollama` (`localhost:11434/v1`).
- **Email Breach Check**: `XposedOrNot` (`api.xposedornot.com/v1/breach-analytics` و `/v1/check-email`) مجاني وأساسي + `HaveIBeenPwned v3` اختياري بمفتاح.
- **Certificate Transparency (OSINT)**: `crt.sh` لاكتشاف الـ `Subdomains`.
- **Web Archive (OSINT)**: `Wayback Machine CDX API` (`web.archive.org/cdx/search/cdx`) لجلب الروابط التاريخية.
- **SMTP & Webhooks**: `Google SMTP` (`smtp.gmail.com`) + `Platform Webhooks` محمية بـ `SSRF Guard`.

---

## القسم التاسع: موسوعة مصطلحات الأمن السيبراني باختصار

- **أنواع `SQL Injection` (6 أنواع):**
  1. `Error-Based SQLi` (استغلال رسائل خطأ القاعدة)
  2. `UNION-Based SQLi` (دمج جدول سري مع نتائج الصفحة)
  3. `Auth Bypass SQLi` (تجاوز الدخول عبر شرط دائم الصدق مثل `' OR 1=1--`)
  4. `Boolean-Based Blind SQLi` (استنتاج البيانات من تغير استجابة الصفحة بين True و False)
  5. `Time-Based Blind SQLi` (استنتاج الثغرة من تأخير `SLEEP(5)`)
  6. `Out-of-Band (OOB) SQLi` (إرسال استعلام DNS/HTTP لسيرفر خارجي)
- **ثغرات أخرى أساسية:**
  `Reflected XSS`، `Stored XSS`، `DOM-Based XSS`، `IDOR / BOLA`، `JWT Attacks (alg:none / Weak Secret / RS256->HS256)`، `CORS Misconfiguration`، `Path Traversal / LFI`، `Null-Byte (%00)`، `SSRF`، `XXE`، `SSTI`، `NoSQL Injection`، `Header Spoofing`، `GraphQL Introspection`، `Mass Assignment`، `Open Redirect`، `Security Headers (CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy)`، `CWE vs CVE`، و `False Positive vs Deduplication`.

---

## القسم العاشر: 35 سؤالاً وإجابة للمناقشة (التركيز الأكبر على الثغرات وكيفية كشفها)

### الجزء الأول: أسئلة الثغرات وكيف تكتشفها Orion بالتفصيل (25 سؤالاً)

1. **ما هي ثغرة `SQL Injection`؟ وكيف تكتشفها منصة Orion؟**
   - تحدث عندما تُدمج مدخلات المستخدم مباشرة في استعلام SQL بدون `Prepared Statements`. تكتشفها Orion عبر `SqlmapScanner` و `AIDeepHunter` بثلاث طرق: إرسال حمولات خطأ مثل `'` و `'))` ومطابقتها مع 24 توقيع خطأ فعلي (`MySQL, MSSQL, Postgres, Oracle, SQLite`)، ومقارنة `Boolean Differential` في حجم ومحتوى الرد، وتشغيل `sqlmap` عند توفره.
2. **كيف تكتشف المنصة ثغرة `SQLi Auth Bypass` في واجهات الـ `JSON API` الحديثة؟**
   - يختبر `SqlmapScanner` نقاط الدخول مثل `/login` و `/signin` بإرسال JSON يحتوي على `' OR 1=1--` في حقل `email` أو `username` مع كلمة مرور خاطئة، ويقارن الرد مع طلب مرجعي خاطئ؛ فإذا تحول الرد إلى `200 OK` وصدر `JWT`، يسجلها فوراً كـ Critical (`CVSS 10.0`) ويمرر هذا الـ JWT تلقائياً لباقي الأدوات لاختبار ما بعد تسجيل الدخول.
3. **ما الفرق بين `In-Band SQLi` و `Blind SQLi`؟ وأيهما أسهل في الاكتشاف؟**
   - في `In-Band` (مثل `Error-Based` و `UNION-Based`) يظهر الخطأ أو البيانات مباشرة في رد الصفحة، ولذلك اكتشافه أسرع. أما في `Blind` (`Boolean` و `Time-Based`) فلا يظهر خطأ؛ بل يختلف محتوى الصفحة أو يتأخر الرد زمنياً مثل `SLEEP(5)`. Orion تغطي النوعين عبر قياس فرق الردود وتحليل الانهيارات غير المعالجة (`Unhandled Database Crash`) و `sqlmap --time-sec`.
4. **ما هي ثغرة `NoSQL Injection`؟ وكيف تصيدها Orion؟**
   - تستهدف قواعد البيانات غير العلائقية مثل `MongoDB` عند قبول كائنات JSON غير مفحوصة النوع. يختبر `AIDeepHunter` مسارات الدخول والبحث بإرسال مشغلات مثل `{"email": {"$ne": null}, "password": {"$ne": null}}`، فإذا تحولت حالة HTTP من خطأ إلى `200 OK` وظهرت بيانات أو توكن دخول، يؤكدها فوراً كـ Critical (`CVSS 9.8`, `CWE-943`).
5. **ما هي ثغرة `SSTI` (`Server-Side Template Injection`)؟ وكيف تتجنب Orion الـ False Positive فيها؟**
   - تحدث عند حقن مدخلات المستخدم داخل محرك قوالب مثل `Jinja2` أو `Twig` فتُنفّذ الأوامر على السيرفر. يرسل `AIDeepHunter` تعابير مثل `{{77*77}}` و `${77*77}` و `#{77*77}`؛ ولأنه قد يوجد رقم صغير مثل `49` بالصدفة في الصفحات، اختارت Orion `77*77 = 5929` وتتحقق أن الناتج `5929` ظهر في الرد بدون انعكاس النص الأصلي `{{77*77}}` (`CVSS 9.4`, `CWE-1336`).
6. **ما هي ثغرة `XXE` (`XML External Entity`)؟ وكيف تكشفها المنصة؟**
   - تحدث عندما يقبل محلل XML تعريفات `DOCTYPE / ENTITY` الخارجية مما قد يسمح بقراءة ملفات السيرفر أو عمل `SSRF`. يرسل `AIDeepHunter` إلى مسارات XML/B2B مثل `/b2b/v2/orders` حمولة XML تحتوي على `<!ENTITY xxe "orion_xxe_canary_91">`؛ فإذا ظهر النص المطبوع `orion_xxe_canary_91` في الرد أو ظهرت أخطاء `libxml/saxparse`، يسجلها فوراً (`CWE-611`).
7. **ما هي أنواع الـ `XSS` الثلاثة؟ وما هو الأصعب في الفحص الآلي؟**
   - `Reflected XSS` (ينعكس البايلود فوراً في الرد)، `Stored XSS` (يُخزن في القاعدة ويصيب كل زائر)، و `DOM-Based XSS` (يحدث بالكامل داخل JavaScript المتصفح بدون تدخل السيرفر). الأصعب هو `DOM XSS` في مواقع React/Angular لأن الخادم يرد بكود HTML فارغ؛ ولهذا تشغّل Orion متصفح `Chromium` عبر `Playwright` داخل `KatanaCrawler` و `DalfoxScanner`.
8. **كيف تصيد المنصة ثغرات `DOM XSS` داخل تطبيقات الـ `SPA`؟**
   - يزور `DalfoxScanner` مسارات التطبيق عبر متصفح `Playwright` حقيقي، كما يفحص ملفات الـ JS للبحث عن دوال خطرة تتجاوز الحماية مثل `bypassSecurityTrustHtml` في Angular، ويختبر انعكاس حمولات HTML/SVG على حقول الإدخال والمعاملات المستخرجة من `LinkFinder`.
9. **ما هي ثغرة `IDOR / BOLA`؟ وكيف تتأكد Orion أنها ثغرة حقيقية وليست صفحة منتجات عامة؟**
   - تعني تغيير معرف الكائن (مثل `/basket/1` إلى `/basket/2`) وقراءة بيانات الغير بدون فحص ملكية. يستبعد `IdorChecker` الكتالوجات العامة (`/products, /countries, /challenges`) أولاً، ثم يختبر الأرقام المتسلسلة ويتحقق أن الرد يحتوي فعلاً على حقول حساسة مثل `email, password, iban, cardnum, totpsecret` وليس رداً فارغاً أو عاماً.
10. **ما هي ثغرات الـ `JWT` الثلاث التي تفحصها Orion؟**
    - يختبر `JwtScanner`: (١) هجوم `alg: none` بتعديل الهيدر وحذف التوقيع وإرسال التوكن المزور حياً إلى مسارات محمية مثل `whoami` و `basket`، (٢) كسر مفتاح الـ `HMAC` الضعيف عبر قائمة كلمات سر شائعة (`COMMON_SECRETS`)، (٣) غياب مدة الصلاحية `exp` مما يجعل التوكن صالحاً للأبد.
11. **كيف يحدث هجوم `JWT Algorithm Confusion`؟ وكيف تكتشفه المنصة عملياً؟**
    - يحدث عندما يوقع السيرفر بـ `RS256` (مفتاح عام وخاص) لكنه يسمح للعميل باختيار `HS256` فيستخدم المفتاح العام كأنه مفتاح سري مشترك! تساعد Orion في رصد ذلك لأن `FfufScanner` يفحص تسرب ملفات مثل `/encryptionkeys/jwt.pub`، ثم يربطه `AttackGraphGenerator` مع ضعف الـ JWT في سلسلة هجوم لتزوير توكن المدير.
12. **ما هي ثغرة `CORS Misconfiguration`؟ ولماذا هي خطيرة؟**
    - تعني رد السيرفر بـ `Access-Control-Allow-Origin` يعكس أي موقع خارجي (أو `null`) مع `Access-Control-Allow-Credentials: true`. خطورتها أن موقعاً خبيثاً يمكنه تشغيل JavaScript في متصفح الضحية وقراءة بياناته الحساسة من الـ API الخاص به. يفحصها `CorsyScanner` بإرسال `Origin` مزيف ومراقبة الرد.
13. **ما هي ثغرة `Path Traversal / LFI`؟ وكيف تختبرها المنصة؟**
    - تعني التلاعب بمسار ملف لقراءة ملفات النظام السرية عبر `../../../../etc/passwd` أو `win.ini`. يختبرها `FfufScanner` و `AIDeepHunter` عبر حقن مسارات الاختراق ومطابقة المؤشرات المؤكدة في الرد مثل `root:x:0:0:` أو `<configuration>` أو `[extensions]`.
14. **ما هي حيلة `Null-Byte Bypass` (`%00` / `%2500`) التي يرصدها النظام؟**
    - يضيف المهاجم `%00` أو `%2500.pdf` في نهاية اسم ملف مطلوب؛ فيتحقق الكود من أن الامتداد ينتهي بـ `.pdf`، بينما نظام التشغيل يتوقف عند البايت الصفري ويقرأ الملف الأصلي السري! تدعم `GhostAnalyst` و `FfufScanner` رصد تجاوزات `HTTP 403 -> HTTP 200`.
15. **ما هي ثغرة `Header Spoofing / Admin Boundary Bypass`؟ وكيف تصيدها Orion؟**
    - تحصل عندما يعتمد السيرفر أو البروكسي العكسي على هيدر قادم من العميل لتحديد أنه من داخل الشبكة أو يطلب مساراً إدارياً. في `AIDeepHunter` إذا أعاد مسار مثل `/admin` رمز `401` أو `403`، يعاد الطلب بإضافة هيدرات مثل `X-Forwarded-For: 127.0.0.1` و `X-Custom-IP-Authorization: 127.0.0.1` و `X-Original-URL: /admin`؛ فإذا تحول الرد إلى `200 OK`، تؤكد الثغرة (`CWE-288`, `CVSS 8.2`).
16. **ما هي ثغرة `Mass Assignment`؟ وكيف يكتشفها `AIDeepHunter`؟**
    - تحدث عندما يمرر الـ Backend كامل كائن الـ JSON القادم من المستخدم مباشرة لقاعدة البيانات دون تصفية الحقول؛ فيرسل المهاجم حقولاً إضافية مثل `role: "admin"` أو `isAdmin: true` ليرفع صلاحياته! يختبر `AIDeepHunter` إرسال هذه الحقول في طلبات التسجيل والتحديث.
17. **ما هي خطورة تفعيل `GraphQL Introspection`؟**
    - هي ميزة تسمح لأي شخص باستعلام `__schema` لقراءة خريطة كل الـ Queries و الـ Mutations والحقول السرية في الـ Backend دفعة واحدة، مما يسهل رسم خريطة الهجوم. يفحصها `AIDeepHunter` في مسارات `/graphql`.
18. **ما هي ثغرة `Open Redirect`؟ وما هو تجاوز الـ `Allowlist Substring`؟**
    - تحدث عندما يقبل معامل مثل `?next=` أو `?redirect=` رابطاً خارجياً فيوجّه الضحية لموقع تصيد (`CWE-601`). يختبر `AIDeepHunter` روابط خارجية مباشرة، كما يختبر حيلة تخطي الفلتر مثل `https://evil.com?target.com` أو `https://target.com.evil.com` إذا كان الفحص يتأكد فقط من وجود اسم الموقع داخل الرابط!
19. **ما هي ثغرة `SSRF`؟ ولماذا يخشى منها في منصات الفحص نفسها؟**
    - تعني إجبار السيرفر على إرسال طلبات إلى شبكته الداخلية مثل `127.0.0.1` أو بيانات السحابة السرية `169.254.169.254`. وهي خطيرة جداً في منصات الفحص لأن المهاجم قد يطلب من المنصة فحص رابط يؤدي لشبكتها الداخلية.
20. **كيف تحمي منصة Orion نفسها من هجوم `SSRF`؟**
    - عبر ملف `ssrf_guard.py` الذي يحل الـ `DNS` قبل كل طلب صادر، ويمنع عناوين الـ Loopback و Link-Local و الـ CGNAT (`100.64.0.0/10`) وأسماء الخدمات الداخلية (`postgres, redis, host.docker.internal`)، كما يغلق التتبع التلقائي للتحويلات (`follow_redirects=False` أو إعادة فحص كل خطوة Redirect) حتى لا يلتف المهاجم بـ `302 Redirect`.
21. **ما هي أهم `Security Headers` التي يفحصها `HeadersAnalyzer`؟ ولماذا كل واحدة مهمة؟**
    - `CSP` (تقييد مصادر السكربتات لمنع أو تحجيم `XSS`)، `HSTS` (إلزام `HTTPS` لمنع `MITM/Downgrade`)، `X-Frame-Options` (منع وضع الموقع في `iframe` خفي لمنع `Clickjacking`)، `X-Content-Type-Options: nosniff` (منع تخمين نوع الملف وتشغيله ككود)، و `Referrer-Policy` (منع تسرب روابط حساسة في هيدر الإحالة).
22. **كيف تكتشف المنصة الأسرار المنسية والملفات الحساسة قبل حتى أن تبدأ الهجوم؟**
    - عن طريق مسارين متكاملين: `SecretFinderScanner` يفكك ملفات الـ JS ويبحث عن مفاتيح AWS/Stripe/GitHub/Firebase/JWT، و `FfufScanner` يبحث في المسارات المباشرة عن `.env`, `.git/HEAD`, `backup.sql`, `dump.sql`, `support/logs` وملفات الإعدادات المكشوفة.
23. **كيف تكشف المنصة ثغرات `Account Enumeration` وغياب حماية التخمين (`Brute-Force`)؟**
    - يفحص `AIDeepHunter` نقاط تسجيل الدخول وأسئلة الأمان ليرى هل يختلف الرد بين إيميل موجود وإيميل غير موجود (مما يسمح بتجميع حسابات المستخدمين)، كما يرسل محاولات سريعة ليتأكد من وجود `Rate Limiting` أو قفل حساب. داخل Orion نفسها تحمي نفسها عبر `DUMMY_HASH` لتوحيد زمن الرد عند غياب الحساب + قفل الحساب بعد 5 محاولات فاشلة.
24. **كيف تكشف المنصة ثغرات الشبكة والمنافذ (`Network Vulnerabilities`) بدون الاعتماد على الأداة الخارجية فقط؟**
    - يشغل `NmapScanner` أداة `nmap -sV` مع سكربتات `NSE` (مثل `smb-vuln-ms17-010`)؛ وإذا لم توجد الأداة يشغل محرك Python TCP Socket Scanner موازٍ، ثم يطابق المنافذ المفتوحة الخطرة (`Telnet:23`, `FTP:21`, `SMB:445`, `RDP:3389`) ويرفع شدتها درجة واحدة (`bump()`) إذا كانت مكشوفة على IP عام.
25. **كيف تقلل Orion الإنذارات الكاذبة (`False Positives`) وتدمج المكرر (`Deduplication`)؟**
    - تستخدم قياسات `Differential` (مقارنة الرد المصاب بالرد المرجعي الطبيعي وتجاهل ردود `429/503` وصفحات الـ SPA العامة التي ترجع 200 دائماً)، وتختار بايلودات مميزة مثل `77*77=5929`، وفي النهاية يمر كل شيء على `GhostAnalyst._deduplicate_vulns` لدمج نفس الثغرة المكتشفة من عدة أدوات، مع السماح للمحلل بتعليم أي نتيجة يدوياً كـ `false_positive`.

---

### الجزء الثاني: أسئلة المعمارية، الـ CVSS، والذكاء الاصطناعي (10 أسئلة)

26. **هل تجلب المنصة سكور `CVSS` من قاعدة بيانات `NVD` العالمية؟**
    - لا؛ المنصة لا تتصل بـ `NVD API` وقت الفحص. تأخذ الدرجة مباشرة من مخرجات الأداة (`Nmap NSE` أو `Nuclei`) أو من القيم المعيارية داخل الكاشفات أو عبر دالة `GhostAnalyst._enrich_finding()`، وتولّد متجه `CVSS:3.1` وتصنيف `CWE` محلياً لضمان السرعة وعدم التأثر بقيود الشبكة.
27. **ما معنى عامل التعقيد `AC` في متجه `CVSS v3.1`؟ وما تأثيره على السكور؟**
    - `AC` (`Attack Complexity`) يقيس مدى صعوبة استغلال الثغرة؛ `L` (`Low`) يعني أن الثغرة تنجح مباشرة بدون شروط نادرة فيرتفع السكور، أما `H` (`High`) فيعني احتياج شروط نادرة مثل توقيت سباق زمني أو إعداد خاص فينخفض السكور.
28. **ما الفرق بين `Security Score` و `Risk Score` و `CVSS` في المنصة؟**
    - `CVSS` (0–10) يقيس خطورة الثغرة الواحدة؛ `Security Score` (0–100 في `scoring.py`) يقيس صحة الهدف بمعادلة خصم ثابتة من الثغرات المفتوحة فقط؛ أما `Risk Score` (0–100 في `GhostAnalyst`) فيلخص الخطر الكلي للتقرير مع إضافة `+5` أو `+10` عند وجود سلاسل هجوم مترابطة.
29. **ما الفرق بين `CWE` و `CVE`؟ ومتى نستخدم كل منهما؟**
    - `CWE` هو تصنيف نوع الخطأ البرمجي نفسه (مثل `CWE-89` للـ SQLi و `CWE-79` للـ XSS)، أما `CVE` فهو رقم ثغرة مسجلة في منتج وإصدار معين (مثل `CVE-2007-0038` لملف `trace.axd`). لذلك معظم ثغرات التطبيقات المخصصة تُصنف بـ `CWE`.
30. **كيف تبني المنصة خريطة الهجوم (`Attack Graph`)؟ وما فائدة الـ `Convergent DAG`؟**
    - يبني `AttackGraphGenerator` رسماً من 4 مراحل (`Entry -> Foothold -> Pivot -> Impact`). الفكرة ليست ربط كل ثغرة بالسيرفر مباشرة، بل إظهار كيف تتجمع ثغرتان معاً في نقطة `Pivot` (مثل تسرب `jwt.pub` + ضعف التحقق من التوكن ← تزوير توكن أدمن ← السيطرة على الحساب).
31. **كيف تعمل بصمة الثغرات (`Finding Fingerprint`) في قاعدة البيانات؟**
    - تحسب من `sha256(org_id | asset | port | rule_key)`؛ فإذا تكرر الفحص لا تتكرر الثغرة في جدول `findings` بل يتحدث تاريخ آخر ظهور، وإذا كانت الثغرة محلولة (`solved`) ثم عادت في فحص جديد يُعاد فتحها تلقائياً.
32. **كيف تضمنون أن المنصة لن تُستخدم في مهاجمة مواقع بدون إذن؟**
    - عبر بوابة تفويض قانونية مزدوجة (`gate.py`) تشترط توقيع `attestation_text` وموافقة الأدمن للأهداف العامة وتحديد `expires_at`، ويعاد الفحص داخل `execute_scan` في الـ Worker قبل لمس الشبكة.
33. **ماذا يحدث لو انقطع الاتصال بمزود الذكاء الاصطناعي أو نفد الرصيد؟**
    - يجرب `UniversalAIAdapter` قائمة `fallback_models` تلقائياً، وإذا تعذر الوصول تماماً يعمل البديل الرياضي والحتمي في `ReconAnalyzer`, `AttackPlanner`, `GhostAnalyst`, `AttackGraphGenerator`, و `analyst.py` (`Offline Fallback`) دون توقف الفحص.
34. **كيف تحمون خصوصية وبيانات العملاء عند استخدام الذكاء الاصطناعي السحابي؟**
    - ينشئ `DataMasker` نسخة معزولة لكل فحص تستبدل كل الـ IPs والإيميلات وأسماء النطاقات برموز `[REDACTED-*]` قبل الإرسال وتعيدها محلياً بعد الرد، كما يمكن للعميل تشغيل نموذج `Ollama` محلي بالكامل.
35. **لماذا فصلتم الفحص عبر `Celery + Redis` ووضعتم `WebSocket` للمتابعة؟**
    - لأن الفحص المتقدم قد يمتد إلى 30 دقيقة؛ تشغيله في طابور منفصل يحافظ على سرعة FastAPI ويعزل أدوات الفحص في حاوية مقيدة، بينما ينقل الـ `WebSocket` الحالة كل ثانية للواجهة بعد إرسال التوكن في أول رسالة JSON وليس في الرابط.
36. **ما فائدة منصة Orion إذا كان يمكنني استخدام أي AI Agent عام لعمل Hunt على الهدف مباشرة؟**
    - الـ AI Agent العام مجرد نموذج لغوي للمحادثة بدون حوكمة أو أدوات فحص حقيقية؛ أما **Orion** فتحوّله إلى منصة أمن سيبراني متكاملة للشركات عبر 5 فروق جوهرية:
      1. **بوابة التفويض القانوني (`gate.py`)**: الـ Agent العشوائي قد يضرب أي موقع بدون إذن، بينما Orion تمنع الفحص تماماً دون توقيع `attestation_text` وموافقة الأدمن وإعادة الفحص داخل الـ `Worker`.
      2. **حماية الخصوصية (`DataMasker`) والـ Local AI**: تمنع تسرب بيانات الشركة السرية للسحابة عبر استبدال الآي بي والإيميلات والدومين بـ `[REDACTED-*]` أو تشغيل `Ollama` محلياً.
      3. **أدوات فحص حقيقية + متصفح فعلي**: الـ LLM لا يفتح `Raw Sockets` مثل `Nmap` ولا يشغّل `Chromium` عبر `Playwright` لكشف `DOM XSS` ولا يختبر 24 توقيع خطأ SQL؛ Orion تدير 19 أداة فحص وتُثبت الثغرة بأدلة قاطعة (`77*77=5929`, `orion_xxe_canary_91`).
      4. **ذاكرة مؤسسية وربط سببي (`Fingerprint` + `Attack Graph`)**: تحفظ البصمة `sha256` لمنع التكرار، وتعيد فتح الثغرة العائدة (`Reopened`)، وتقارن الفحوصات (`Scan Diff`)، وتربط الثغرات في `Attack Graph` يظهر تصعيد الهجوم (`Pivot -> Impact`).
      5. **عزل واستمرارية (`SSRF Guard + Docker + Offline Fallback`)**: تحمي المنصة نفسها من خداع `SSRF` وتفصل حاوية الفحص عن الأسرار، وإذا انقطع الـ AI يكمل النظام عبر `Rule-Based Fallback` ويصدر تقارير `PDF/HTML/CSV`.

</div>
