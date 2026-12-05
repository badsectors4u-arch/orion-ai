# Orion Security Platform — Live Defense Contingency & Fallback Plan

- **Project:** Orion Autonomous Security Platform (`https://orion1.me`)
- **Owner:** Member 5 — QA Lead & Release Gatekeeper (BadSectors Team)
- **Objective:** Guarantee a seamless, zero-downtime 12-minute graduation defense regardless of hall Wi-Fi instability, VPS latency, external target downtime, or Cloud LLM API rate limits.

---

## 1. Five-Tier Failover Architecture

If any technical failure occurs during the live demonstration, the team transitions smoothly to the next available tier within **15 seconds** without breaking presentation flow.

### Tier 1: Primary Live Production Environment (Default)
- **Target:** `https://orion1.me` & `https://orion1.me/app/` (Pre-installed Standalone Desktop PWA).
- **Network:** Dedicated 4G/5G mobile hotspot (preferred over crowded university Wi-Fi).
- **Active State:** Pre-authenticated persistent session (`david`) + SuperAdmin session ready in an isolated browser profile; pre-completed benchmark scans (`01d9ce8a` on `ginandjuice.shop` and `3c47fa87` on `demo.testfire.net`) bookmarked for instant inspection.

### Tier 2: Local Docker Compose Stack (VPS / Production Outage)
- **Trigger:** `orion1.me` returns `5xx` or high latency (`> 5s`), while local laptop resources are healthy.
- **Action:** Switch browser tab to `http://localhost:5173` (or `http://localhost:8000`) running the pre-warmed local Docker stack (`FastAPI` + `PostgreSQL` + `Redis` + `Celery`) seeded with the exact same benchmark scans and findings.
- **Local Vulnerable Target:** Pre-started `vulnerables/web-dvwa` container on `http://localhost:8080` for live scan demonstration.

### Tier 3: Air-Gapped Local Ollama Showcase (Internet / Cloud AI Outage)
- **Trigger:** Hall internet drops completely or Cloud LLM API (`OpenAI` / `Gemini`) times out.
- **Strategic Pivot:** Turn the outage into a **live architectural strength**.
- **Action:** Switch Orion's **AI Configuration** to **`Local Ollama`** (`llama3.1:8b` or `deepseek-r1:8b` pre-loaded in RAM). Demonstrate `Ghost Copilot` and `AttackGraphGenerator` running **100% offline** with zero outbound traffic—directly proving Orion's enterprise data-sovereignty capability.

### Tier 4: Pre-Seeded Historical Scans & Offline Artifacts (Scanner / Target Hang)
- **Trigger:** Live target (`ginandjuice.shop` / `demo.testfire.net`) rate-limits or hangs mid-scan.
- **Action:** Leave the live scan running in the background and immediately open the pre-completed scans (`01d9ce8a`, `7186b3bb`, `3c47fa87`) to demonstrate:
  - 4-Stage Multi-Hop Causal Attack Graph + Top-Right Hover Card.
  - `Scan Diff` (`7186b3bb` vs. `01d9ce8a`, `+50%` Deep Audit discovery uplift).
  - Locally saved **Executive PDF**, **Standalone HTML**, and **Sanitized CSV** exports located in `QA_Evidence/exports/`.

### Tier 5: Pre-Recorded 1080p HD Walkthrough Video (Total Hardware / Stack Failure)
- **Trigger:** Complete laptop crash, Docker failure, or projector/browser freeze.
- **Action:** Play the pre-recorded, narrated-off **1080p MP4 Demo Video** (`QA_Evidence/orion_live_demo_backup.mp4`, stored on both the primary laptop and a backup USB drive) while presenters speak live over the exact 12-minute timeline. Supplement QA proof with high-resolution screenshots (`01` through `13e`).

---

## 2. Rapid Failure Decision Matrix

| Failure Scenario | Max Wait Time | Immediate Failover Action | Smooth Presenter Transition Line |
| :--- | :---: | :--- | :--- |
| **Hall Wi-Fi drops** | `10 sec` | Switch to pre-paired 4G/5G hotspot; if unavailable, jump to **Tier 2 + Tier 3 (Offline Ollama)**. | *"Notice how even without external connectivity, Orion's air-gapped Local Ollama engine keeps our entire AI workflow operational."* |
| **Live scan takes too long** | `20 sec` | Keep Phase 1–2 WebSocket telemetry visible briefly, then switch to pre-completed scan `01d9ce8a` (**Tier 4**). | *"While the autonomous Deep Audit continues in the background, let's inspect the completed 20-minute audit dossier on this exact target."* |
| **Cloud AI Copilot times out** | `10 sec` | Toggle provider to `Local Ollama` (**Tier 3**) or show `06_ghost_copilot.jpg`. | *"To demonstrate our Hybrid AI Adapter's resilience, let's route this query directly to our local Ollama model."* |
| **PDF/HTML export fails live** | `5 sec` | Open pre-exported `orion_executive_report.pdf` and `sanitized_findings.csv` from desktop folder (**Tier 4**). | *"Here is the generated executive PDF dossier and formula-sanitized CSV produced by this exact scan."* |
| **Primary laptop freezes** | `15 sec` | Plug HDMI into Backup Laptop #2 (already logged into `orion1.me` + backup MP4 ready — **Tier 5**). | *"Switching to our secondary presenter workstation to continue the SuperAdmin and QA walkthrough."* |

---

## 3. Team Emergency Roles

- **Primary Presenter Laptop (Member 1 / 3):** Runs the live Standalone Desktop PWA (`https://orion1.me/app/`) and slides.
- **Backup Workstation & Hotspot Host (Member 5):** Keeps a mirrored browser session logged in, holds the local Docker + Ollama stack warmed up, and carries the backup USB drive with the 1080p MP4 video, PDF/HTML exports, and `QA_Evidence/` folder.
- **VPS & Backend Monitor (Member 4):** Monitors Nginx, FastAPI, PostgreSQL, and Celery worker health via SSH during the defense.

---

## 4. Pre-Defense Verification Checklist

### T-24 Hours (One Day Before Defense)
- [ ] Run full `pytest -v ../tests` (`98+` tests + `test_qa_extensions.py`) and confirm `0 failed`.
- [ ] Run `cd app && npm run build && npm run test:e2e` (`72+` Playwright checks) and confirm `0 failed`.
- [ ] Verify `28/28` Postman API Suite passes against `https://orion1.me`.
- [ ] Record the 1080p backup walkthrough video (`orion_live_demo_backup.mp4`) and copy it + `QA_Evidence/` to a backup USB drive.
- [ ] Pre-pull local Ollama model (`ollama pull llama3.1:8b`) and verify offline inference works with Wi-Fi disabled.

### T-2 Hours (Morning of Defense)
- [ ] Charge both primary and backup laptops to `100%` and pack power adapters + HDMI/USB-C dongles.
- [ ] Verify `https://orion1.me/` and `https://orion1.me/app/` respond with `HTTP 200 OK` over mobile hotspot.
- [ ] Confirm test account (`david`) has sufficient credits (`>= 100` credits) for a live scan demonstration.
- [ ] Pre-open all required tabs: Landing `#get-app`, Standalone Desktop PWA, completed scan `01d9ce8a` (Attack Graph), Scan Diff (`7186b3bb` vs `01d9ce8a`), and SuperAdmin `/platform`.

### T-15 Minutes (In the Defense Hall)
- [ ] Connect HDMI to projector and verify `1920×1080` resolution scaling (zoom `100%–110%` so Attack Graph and text are crisp from the back row).
- [ ] Enable **Do Not Disturb** mode on both laptops (silence Slack, WhatsApp, and OS pop-ups).
- [ ] Confirm mobile hotspot connection is active and stable.