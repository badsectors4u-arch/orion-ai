# Orion Security Platform — Air-Gapped Local AI (Ollama) Verification Protocol

- **Feature Tested:** Hybrid Universal AI Adapter — Offline Local LLM Mode (`Ollama`)
- **Evaluator:** Member 5 — QA Lead & Security Auditor (BadSectors Team)
- **Target Architecture:** Air-Gapped Local Deployment (Internet Disconnected)
- **Local Vulnerable Target:** DVWA (`vulnerables/web-dvwa` via Docker) or OWASP Juice Shop (`bkimminich/juice-shop`)
- **Local LLM Models Supported:** `deepseek-r1:8b`, `llama3.1:8b`, or `qwen2.5-coder:7b`

---

## 1. Objective

Verify that Orion's four core AI components—**`AttackPlanner`**, **`AIDeepHunter`**, **`AttackGraphGenerator`**, and **`GhostAnalyst` / `AIAssistantWidget`**—operate end-to-end in a completely **air-gapped environment** using a local **Ollama** inference server with **zero outbound internet traffic** (guaranteeing enterprise data sovereignty and zero third-party telemetry leakage).

---

## 2. Pre-Test Environment Setup

1. **Pull and start local Ollama model (while online):**
   ```powershell
   ollama pull llama3.1:8b
   ollama serve
   ```
2. **Start local vulnerable target container (DVWA):**
   ```powershell
   docker run -d --name orion-dvwa -p 8080:80 vulnerables/web-dvwa
   ```
3. **Configure Orion AI Settings:**
   - Navigate to `AI Configuration` in Orion (`/app/`).
   - Switch provider from `Cloud AI` to **`Local Ollama`**.
   - Set Endpoint URL: `http://host.docker.internal:11434` (or `http://127.0.0.1:11434` for native backend).
   - Set Model Name: `llama3.1:8b` and save settings.
4. **Disconnect Internet:**
   - Disable Wi-Fi / Ethernet adapter (or enable Airplane Mode) to enforce strict air-gap isolation.

---

## 3. Execution & Verification Checklist

| Step | Component Under Test | Verification Action | Expected Result | Status |
| :---: | :--- | :--- | :--- | :---: |
| **1** | **Network Isolation** | Run `ping 8.8.8.8` and monitor DevTools Network tab / Wireshark | `0` outbound packets to external AI APIs (`api.openai.com`, `generativelanguage.googleapis.com`, etc.) | `[ ] Pending Local Run` |
| **2** | **`AttackPlanner`** | Initiate a `Standard Web & AI` scan against local DVWA target | Scan plan generated locally via Ollama without timeout or cloud fallback | `[ ] Pending Local Run` |
| **3** | **`GhostAnalyst`** | Inspect completed findings dossier (`Threat Analysis`, `PoC`, `Remediation Code`) | Full structured remediation guidance generated locally | `[ ] Pending Local Run` |
| **4** | **`AttackGraphGenerator`** | Open `AI Attack Chain Map` tab on the completed scan | 4-stage convergent DAG (`Entry -> Footholds -> Pivots -> Impacts`) rendered cleanly | `[ ] Pending Local Run` |
| **5** | **`AIAssistantWidget` (Ghost Copilot)** | Ask: *"Explain the highest-severity SQLi finding and provide a parameterized fix."* | Contextual response streamed from local Ollama instance | `[ ] Pending Local Run` |
| **6** | **Report Export** | Export `Executive PDF` and `CSV` from the offline scan | Valid `%PDF-` report and sanitized CSV generated with zero external CDN dependencies | `[ ] Pending Local Run` |

---

## 4. Evidence & Metrics Log (To Be Completed Upon Local Execution)

- **Ollama Model Used:** `_____________________`
- **Hardware Spec (CPU/GPU/RAM):** `_____________________`
- **Total Offline Scan Duration:** `_____ seconds`
- **Ghost Copilot Local Inference Latency:** `_____ seconds`
- **Outbound External Requests Detected:** `0`
- **Evidence Screenshots:**
  - `14a_ollama_config_offline.jpg` (Airplane mode active + Ollama configured)
  - `14b_ollama_attack_graph_copilot.jpg` (Generated Attack Graph + Ghost Copilot offline reply)