# Orion Security Platform — Official User Manual & Operations Guide

- **Platform:** Orion Autonomous Security Platform (`https://orion1.me` & `https://orion1.me/app/`)
- **Audience:** Security Analysts, Penetration Testers, Organization Admins, and Platform SuperAdmins
- **Version:** Production Release (BadSectors Team)

---

## 1. Getting Started & Account Security

### 1.1 Registration & Mandatory 2FA
1. Navigate to `https://orion1.me/app/` and click **Register**.
2. Enter your organization details, username/email, and a strong password.
3. **Mandatory Two-Factor Authentication (2FA):**
   - **Standard & Organization Users:** A 6-digit **Email OTP** is sent via SMTP upon registration and login.
   - **Master SuperAdmin:** Protected by **TOTP Authenticator App**, **WebAuthn / Passkeys**, and single-use **Recovery Codes**.

### 1.2 Persistent Sliding Session
Orion stores an authenticated bearer token (`orion.token`) in browser `localStorage` and automatically renews it via `POST /api/auth/refresh`. Your session remains active across page reloads, new tabs, and standalone PWA relaunches until you explicitly click **Sign Out** or revoke tokens via password change.

---

## 2. Installing Orion as a Desktop or Mobile App (PWA)

Orion is a full **Progressive Web App (PWA)** powered by `manifest.webmanifest` and `sw.js`.

### 2.1 Desktop Installation (Windows / macOS — Chrome & Edge)
1. Visit `https://orion1.me/#get-app` or `https://orion1.me/app/?install=1`.
2. Click the **Install Orion App** button in the top navigation bar (or the browser address bar install icon).
3. Orion launches in a dedicated standalone OS window with native window controls and persistent authentication.

### 2.2 Mobile Installation (Android & iOS)
- **Android (Chrome):** Open `https://orion1.me/app/`, tap the menu (`⋮`), and select **Install app** / **Add to Home screen**.
- **iOS (Safari):** Open `https://orion1.me/app/`, tap the **Share** icon, and choose **Add to Home Screen**.

---

## 3. Elastic Credit System & Subscription Tiers

Orion uses a transparent, compute-aligned credit model instead of rigid daily scan caps:

| Scan Type | Credit Cost | Formula / Scope |
| :--- | :---: | :--- |
| **Network Scan** | `5` Credits | Nmap port/service discovery & network topology |
| **Standard Web & AI** | `10` Credits | Full 5-phase web pipeline + ~150s AI hunt |
| **Advanced Deep Audit (`7–30` min)** | `25 – 94` Credits | Dynamic formula: $\text{Credits} = 4 + (3 \times \text{Minutes})$ |
| **Dark Web Threat Intel (`Breach Check`)** | `0` Credits | Unlimited breach lookups without deducting scan quota |

### Subscription Plans
1. **Free Starter:** `100` credits / month.
2. **Pro Pentester:** `500` credits / month.
3. **Security Team:** `2,000` credits / month.
4. **Enterprise Autonomous:** `Unlimited` credits + dedicated support.

*Note: If your remaining credits are lower than the selected scan cost, Orion disables the launch button and blocks execution (`HTTP 402/429`) to prevent partial scans.*

---

## 4. Managing Authorized Targets (`Assets & Scope`)

Before scanning any asset, you must register and authorize it:
1. Go to **Assets & Scope** and click **Add an authorized target**.
2. Choose **Web** (URL/domain) or **Network** (public IP/CIDR).
3. Complete the **Authorization Attestation** (minimum `15` characters explaining your legal permission) and check **I am authorized**.
4. **Built-in Safety Guardrails:** Orion automatically blocks private/loopback ranges (`127.0.0.1`), cloud metadata endpoints (`169.254.169.254`), and shell metacharacters (`;`, `|`, `&`).
5. Organization Admins can approve or **Revoke** targets at any time.

---

## 5. Launching Scans & Reading Results

### 5.1 Configuring a Scan
1. Navigate to **New Scan** and select an approved target.
2. Choose **Standard Web & AI (`10` cr)** for rapid triage or **Advanced Deep Audit** and adjust the duration slider (`7` to `30` minutes) to see real-time credit pricing.
3. Monitor live progress across all 5 phases via WebSocket telemetry. An executive summary is emailed automatically upon completion.

### 5.2 Interactive Multi-Hop Attack Chain Map
Open any completed scan and select the **AI Attack Chain Map** tab:
- **4-Stage Layout:** `Perimeter` $\rightarrow$ `Multi-Row Footholds` $\rightarrow$ `Chained Pivots (2+)` $\rightarrow$ `Target Impacts`.
- **Hover Inspection:** Hover over any node to display technical metadata instantly in the top-right floating card (`.map-hover-card`).
- **Step Inspector:** Click any node to view `Requires` preconditions and `Leads To` downstream impacts.

### 5.3 Finding Dossier, Exports & Scan Diff
- **Finding Dossier:** Click any vulnerability to inspect **Threat Analysis**, **HTTP Proof of Concept (PoC)**, **Before/After Remediation Code**, and **CWE / CVSS v3.1** tags.
- **Reports:** Export **Executive PDF**, **Standalone HTML**, or **Sanitized CSV** (all formula characters `=`, `+`, `-`, `@` are escaped automatically).
- **Scan Diff & Regression Engine:** Compare two scans of the same target (`Baseline` vs. `Comparison`) to track `Resolved`, `New Regressions`, and `Persistent` findings.

---

## 6. Ghost Copilot & Air-Gapped Local AI (Ollama)

- **Ghost Copilot:** Click the floating Ghost icon on any page to ask context-aware remediation questions about your active scan.
- **Offline Local AI (Ollama):** Navigate to **AI Configuration**, switch the provider to **Local Ollama**, enter your local endpoint (`http://127.0.0.1:11434`) and model name (`llama3.1:8b` or `deepseek-r1:8b`), and run the entire AI pipeline with zero outbound internet traffic.