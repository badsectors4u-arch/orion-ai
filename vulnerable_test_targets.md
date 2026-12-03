# 🎯 دليل أهداف الاختبار المصابة بالثغرات (20 موقعاً وتطبيقاً للتجربة والقياس على منصة Orion)

> **تنبيه أمني وقانوني مهم**:  
> جميع المواقع والتطبيقات الواردة في هذا الملف هي **بيئات تدريبية مصابة عمداً بالثغرات (Intentionally Vulnerable Web Applications)** ومخصصة لأغراض التعليم والاختبار وقياس دقة الماسحات الأمنية فقط.  
> يُمنع تماماً استخدام المنصة ضد أي موقع حقيقي لا تملك تفويضاً صريحاً باختباره.

---

## 💡 ملاحظة مهمة عند الاختبار داخل منصة Orion
1. **المواقع العامة الأونلاين (القسم الأول: 1–10)**: يمكنك إضافتها مباشرة في `Assets & Scope` كهدف `Web` ثم فحصها بوضع `Standard` أو `Advanced Deep Audit`. (تنبيه: بعض مواقع Heroku المجانية مثل Juice Shop قد تحتاج لفتحها في المتصفح ثانيةً لإيقاظها إذا كانت في وضع الخمول).
2. **التطبيقات المحلية عبر Docker (القسم الثاني: 11–20)**: منصة Orion تحظر فحص `localhost` و `127.0.0.1` وروابط الشبكة الداخلية لحماية السيرفر من ثغرات **SSRF**. لتجربة تطبيقات Docker هذه على Orion، شغّلها على خادم VPS تجريبي (IP عام أو دومين فرعي مخصص للاختبار) ثم أضفه في `Assets & Scope`.

---

## 🌐 القسم الأول: مواقع أونلاين جاهزة ومصرح باختبارها مباشرة (10 مواقع)

### 1. OWASP Juice Shop (Demo)
- **الرابط**: `https://juice-shop.herokuapp.com`
- **الوصف**: أشهر متجر إلكتروني حديث مصمم بتقنية **Angular SPA + Node.js/Express + SQLite/JWT** ويحتوي على نحو **192 تحدياً** تغطي كافة فئات OWASP Top 10 وأمن الـ APIs.
- **الثغرات الموجودة فيه**:
  - **SQL Injection** في تسجيل الدخول والبحث (`/rest/products/search`).
  - **DOM XSS & Reflected XSS** (بما فيها تجاوز `DomSanitizer` في Angular).
  - **JWT Algorithm Confusion (`RS256` &rarr; `HS256`)** مع تسريب المفتاح العام عبر `/encryptionkeys/jwt.pub`.
  - **IDOR / Broken Access Control** (استعراض سلات وبيانات مستخدمين آخرين و`/score-board`).
  - **Sensitive Data Exposure** (مجلد `/ftp` المكشوف وملفات نسخ احتياطية وسجلات).
  - **Mass Assignment** و **NoSQL / GraphQL / XXE** و **Missing Security Headers**.
- **الوضع المقترح في Orion**: `Advanced Deep Audit` (`15`–`30` دقيقة).

### 2. PortSwigger Gin & Juice Shop
- **الرابط**: `https://ginandjuice.shop`
- **الوصف**: موقع متجر إلكتروني تفاعلي حديث أنشأته شركة **PortSwigger** (مطوّرة Burp Suite) لمحاكاة التطبيقات الواقعية الحديثة مع تعقيدات في الـ JavaScript والـ APIs.
- **الثغرات الموجودة فيه**:
  - **SQL Injection** (بما فيها Blind / Union SQLi).
  - **Cross-Site Scripting (XSS)** (Stored & DOM).
  - **Cross-Site Request Forgery (CSRF)** و **CORS Misconfiguration**.
  - **Server-Side Template Injection (SSTI)** و **SSRF** و **Broken Authentication**.
  - **Web Cache Poisoning** و **Information Disclosure**.
- **الوضع المقترح في Orion**: `Advanced Deep Audit` (`10`–`15` دقيقة).

### 3. Acunetix TestPHP (VulnWeb)
- **الرابط**: `http://testphp.vulnweb.com`
- **الوصف**: موقع اختبار كلاسيكي مبني بلغة **PHP + MySQL** تديره شركة Acunetix/Invicti خصيصاً لقياس كفاءة أدوات فحص الويب.
- **الثغرات الموجودة فيه**:
  - **SQL Injection** في صفحات المنتجات والفئات والبحث (`artists.php`, `listproducts.php`).
  - **Reflected & Stored XSS** في حقول البحث والتعليقات وملف المستخدم.
  - **Local File Inclusion (LFI) / Directory Traversal** (`showimage.php?file=...`).
  - **Missing Security Headers** ونقل البيانات عبر **HTTP غير مشفر**.
  - **Directory Listing & Exposed Backup/Info Files**.
- **الوضع المقترح في Orion**: `Standard Web & AI` أو `Advanced Deep Audit` (`7` دقائق).

### 4. Acunetix TestHTML5 (SPA / AJAX VulnWeb)
- **الرابط**: `http://testhtml5.vulnweb.com`
- **الوصف**: موقع اختباري حديث يعتمد على **HTML5 + AJAX + Client-Side JavaScript** لاختبار قدرة الزواحف (Crawlers مثل Katana و LinkFinder) على قراءة الـ JS.
- **الثغرات الموجودة فيه**:
  - **DOM-based XSS** عبر استدعاءات AJAX غير المعقمة.
  - **CORS Misconfiguration** (تسمح بالوصول العابر للنطاقات).
  - **JSON / REST API Injection & Parameter Tampering**.
  - **Insecure LocalStorage / Client-Side Session Exposure**.
- **الوضع المقترح في Orion**: `Advanced Deep Audit` (`7`–`10` دقائق).

### 5. Acunetix TestASP (Classic ASP VulnWeb)
- **الرابط**: `http://testasp.vulnweb.com`
- **الوصف**: تطبيق ويب تقليدي يعمل على **Microsoft IIS + Classic ASP + SQL Server** لاختبار ثغرات بيئات ويندوز القديمة.
- **الثغرات الموجودة فيه**:
  - **MSSQL SQL Injection** مع تسريب رسائل خطأ قاعدة البيانات.
  - **Reflected & Stored XSS** في النماذج والمنتدى.
  - **Authentication Bypass** وضعف إدارة الجلسات.
  - **Server Version & Stack Trace Disclosure**.
- **الوضع المقترح في Orion**: `Standard Web & AI`.

### 6. Acunetix TestASP.NET (ASP.NET VulnWeb)
- **الرابط**: `http://testaspnet.vulnweb.com`
- **الوصف**: تطبيق ويب يعمل على **ASP.NET** لاختبار الثغرات المرتبطة بتطبيقات `.NET` وإعدادات `ViewState` وIIS.
- **الثغرات الموجودة فيه**:
  - **SQL Injection** و **XSS** في حقول البحث وتعديل الحساب.
  - **ASP.NET ViewState / Misconfiguration**.
  - **Detailed Error Messages & Path Disclosure**.
  - **Missing HSTS / CSP / X-Frame-Options**.
- **الوضع المقترح في Orion**: `Standard Web & AI`.

### 7. Acunetix REST API Sandbox (VulnWeb)
- **الرابط**: `http://rest.vulnweb.com`
- **الوصف**: خدمة **RESTful API** مصابة بالثغرات مخصصة لاختبار اكتشاف نقاط النهاية (Endpoints) وفحص الـ JSON APIs.
- **الثغرات الموجودة فيه**:
  - **SQL Injection** داخل معاملات JSON/REST.
  - **Broken Object Level Authorization (BOLA / IDOR)**.
  - **Improper HTTP Methods & CORS Permissive Headers**.
  - **Missing Rate Limiting & Information Leakage**.
- **الوضع المقترح في Orion**: `Advanced Deep Audit` (`7` دقائق).

### 8. Altoro Mutual (IBM Demo Testfire)
- **الرابط**: `https://demo.testfire.net`
- **الوصف**: موقع بنكي وهمي (**Altoro Mutual**) توفره IBM/HCL AppScan لاختبار ثغرات التطبيقات المصرفية.
- **الثغرات الموجودة فيه**:
  - **SQL Injection** في صفحة تسجيل الدخول (`' OR 1=1--`) وصفحة البحث.
  - **Reflected XSS** في شريط البحث ونموذج الملاحظات.
  - **Privilege Escalation & Weak Session Cookies**.
  - **Exposed Admin / Swagger / Debug Paths**.
- **الوضع المقترح في Orion**: `Standard Web & AI` أو `Advanced Deep Audit` (`7` دقائق).

### 9. Zero Bank (Micro Focus WebAppSecurity)
- **الرابط**: `http://zero.webappsecurity.com`
- **الوصف**: موقع بنكي تدريبي معروف يُستخدم لاختبار سيناريوهات المصادقة والـ CSRF وحقن البيانات.
- **الثغرات الموجودة فيه**:
  - **Weak Credentials & Broken Authentication**.
  - **Cross-Site Scripting (XSS)** في نتائج البحث والتحويلات.
  - **Cross-Site Request Forgery (CSRF)** في التحويل المالي.
  - **Plaintext HTTP Traffic & Missing Security Headers**.
- **الوضع المقترح في Orion**: `Standard Web & AI`.

### 10. Google Gruyere
- **الرابط**: `https://google-gruyere.appspot.com`
- **الوصف**: تطبيق تدوين مصغر طوّرته **Google** لتعليم اكتشاف ثغرات الويب وحماية التطبيقات. (يمنحك رابطاً معزولاً خاصاً بك بمجرد الضغط على Agree & Start).
- **الثغرات الموجودة فيه**:
  - **Stored & Reflected XSS** (في التغريدات وملف التعريف).
  - **CSRF** و **Path Traversal** (قراءة ملفات السيرفر وتعديلها).
  - **Privilege Escalation** (ترقية حساب مستخدم عادي إلى Admin عبر حقن معاملات خفية).
  - **Denial of Service (DoS)** و **Insecure Cookies**.
- **الوضع المقترح في Orion**: `Standard Web & AI`.

---

## 🐳 القسم الثاني: تطبيقات ثغرات احترافية للتشغيل عبر Docker (10 تطبيقات)

> تُشغَّل هذه التطبيقات على خادم اختباري أو VPS خارجي بسطر أمر واحد عبر Docker، وتغطي أنواعاً متقدمة من الثغرات (APIs، GraphQL، SSRF، Deserialization، Upload).

### 11. DVWA (Damn Vulnerable Web Application)
- **أمر التشغيل**: `docker run -d -p 8080:80 vulnerables/web-dvwa`
- **الوصف**: التطبيق التعليمي الأشهر المبني بـ PHP/MySQL بمستويات صعوبة قابلة للتعديل (`Low`, `Medium`, `High`).
- **الثغرات الموجودة فيه**:
  - **SQL Injection & Blind SQLi**
  - **Command Injection (OS RCE)**
  - **XSS (Reflected, Stored, DOM)**
  - **CSRF, File Inclusion (LFI/RFI), Unrestricted File Upload, Brute Force, Weak Session IDs**.

### 12. OWASP WebGoat
- **أمر التشغيل**: `docker run -d -p 8081:8080 webgoat/webgoat`
- **الوصف**: مشروع رسمي من **OWASP** مبني بـ **Java Spring Boot** يعلّم استغلال الثغرات خطوة بخطوة.
- **الثغرات الموجودة فيه**:
  - **SQL Injection & Insecure Deserialization**
  - **XXE (XML External Entity Injection)**
  - **JWT Vulnerabilities** و **SSRF**
  - **Broken Access Control (IDOR)** و **Path Traversal**.

### 13. OWASP Mutillidae II
- **أمر التشغيل**: `docker run -d -p 8082:80 citizenstig/nowasp`
- **الوصف**: تطبيق PHP ضخم يضم أكثر من **40 ثغرة وتحدياً** مصنفة حسب معايير OWASP Top 10.
- **الثغرات الموجودة فيه**:
  - **SQLi, LDAP Injection, XML/XPath Injection**
  - **XSS (HTML5, DOM, Reflected, Stored)**
  - **Clickjacking, HTTP Parameter Pollution, Cookie Tampering**
  - **Privilege Escalation & Sensitive File Disclosure**.

### 14. bWAPP (Buggy Web Application)
- **أمر التشغيل**: `docker run -d -p 8083:80 raesene/bwapp`
- **الوصف**: بيئة شاملة تضم أكثر من **100 ثغرة ويب** مختلفة مصنفة بدقة من البسيط إلى المعقد.
- **الثغرات الموجودة فيه**:
  - **Heartbleed / SSL Issues & Header Injection**
  - **SQLi, OS Command Injection, PHP Code Injection**
  - **SSRF, XXE, Insecure Direct Object Reference (IDOR)**
  - **WebDAV / CORS / Clickjacking / CSRF**.

### 15. OWASP crAPI (Completely Ridiculous API)
- **أمر التشغيل**: عبر `docker compose` من مستودع `OWASP/crAPI` الرسمي.
- **الوصف**: تطبيق حديث مصمم خصيصاً لتعليم واختبار **OWASP API Security Top 10** (ميكروسيرفس + JWT + MongoDB/Postgres).
- **الثغرات الموجودة فيه**:
  - **BOLA (Broken Object Level Authorization)**
  - **BFLA (Broken Function Level Authorization)**
  - **Mass Assignment & Excessive Data Exposure**
  - **JWT Forgery (`kid` injection / weak key)** و **SSRF** و **NoSQL Injection**.

### 16. VAmPI (Vulnerable API)
- **أمر التشغيل**: `docker run -d -p 5000:5000 erev0s/vampi`
- **الوصف**: واجهة برمجة تطبيقات خفيفة (Python/Flask + OpenAPI/Swagger) مصابة بأهم ثغرات الـ APIs الحديثة.
- **الثغرات الموجودة فيه**:
  - **BOLA / IDOR** (تعديل واستعراض حسابات مستخدمين آخرين).
  - **Exposed Swagger/OpenAPI Documentation** مع مسارات غير محمية.
  - **Mass Assignment** (رفع الصلاحيات إلى Admin أثناء التسجيل/التحديث).
  - **SQL Injection** و **Weak JWT Implementation**.

### 17. DVGA (Damn Vulnerable GraphQL Application)
- **أمر التشغيل**: `docker run -d -p 5013:5013 dolevf/dvga`
- **الوصف**: تطبيق مخصص بالكامل لاختبار ثغرات **GraphQL** واكتشافها.
- **الثغرات الموجودة فيه**:
  - **GraphQL Introspection Enabled** (كشف المخطط الكامل Schema).
  - **SQL Injection & OS Command Injection** عبر حقول GraphQL.
  - **Denial of Service (Batching / Deep Nested Queries)**.
  - **Broken Authorization & Information Disclosure**.

### 18. Hackazon
- **أمر التشغيل**: `docker run -d -p 8084:80 mutzel/all-in-one-hackazon`
- **الوصف**: موقع تجارة إلكترونية واقعي ومعقد (AJAX + REST + Mobile API + Web Frontend) طوّرته Rapid7 لاختبار الماسحات الاحترافية.
- **الثغرات الموجودة فيه**:
  - **SQL Injection & Blind SQLi** في سلة التسوق والبحث.
  - **Stored & DOM XSS** في تقييمات المنتجات.
  - **XXE** و **CSRF** و **IDOR** في الطلبات والفواتير.
  - **Weak Password Reset & Broken Access Control**.

### 19. XVWA (Xtreme Vulnerable Web Application)
- **أمر التشغيل**: `docker run -d -p 8085:80 tuxotron/xvwa`
- **الوصف**: تطبيق ويب بسيط وسريع بلغة PHP يركز على الثغرات الكلاسيكية والمتقدمة معاً.
- **الثغرات الموجودة فيه**:
  - **SQL Injection & XPATH Injection**
  - **Command Injection & Server-Side Request Forgery (SSRF)**
  - **Insecure Object Reference (IDOR)**
  - **File Inclusion (LFI/RFI)** و **Unrestricted File Upload** و **CSRF**.

### 20. OWASP Bricks
- **أمر التشغيل**: `docker run -d -p 8086:80 citizenstig/owaspbricks`
- **الوصف**: تطبيق تدريبي خفيف ومباشر من مشاريع OWASP يركز على أساسيات استغلال صفحات الدخول ورفع الملفات.
- **الثغرات الموجودة فيه**:
  - **Login Page SQL Injection**
  - **Content Page SQLi & Error-Based Extraction**
  - **Arbitrary File Upload** (رفع Web Shell)
  - **Broken Authentication & Weak Cookies**.

---

## 📊 ملخص سريع لاختيار الهدف المناسب حسب نوع الفحص في Orion

| نوع الثغرات المراد اختبارها | أفضل أهداف من القائمة |
|:---|:---|
| **ثغرات الـ SPA الحديثة (Angular/JS, JWT, DOM XSS, GraphQL)** | `juice-shop.herokuapp.com`, `ginandjuice.shop`, `testhtml5.vulnweb.com`, `DVGA` |
| **ثغرات الحقن الكلاسيكية (SQLi, XSS, LFI, Error Disclosure)** | `testphp.vulnweb.com`, `demo.testfire.net`, `DVWA`, `Mutillidae II` |
| **ثغرات الـ REST APIs والصلاحيات (IDOR/BOLA, Mass Assignment)** | `rest.vulnweb.com`, `OWASP crAPI`, `VAmPI`, `juice-shop.herokuapp.com` |
| **ثغرات الشبكات والمنافذ والخدمات المكشوفة** | أي خادم VPS تجريبي عليه حاويات Docker المذكورة (`Nmap` + `Web`) |
