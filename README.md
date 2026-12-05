# Orion: AI Powered Security Assessment

On-prem security assessment platform: register the networks and sites you are authorized to test, review an
approved plan, scan, and get evidence-based findings, a network map and reports. Two-factor sign-in is mandatory,
roles are Admin / Security Analyst / Viewer-Auditor, and nothing is scanned without a recorded authorization.

```
code/                 Application source code (app/, backend/, desktop/, orion-website/, scripts/, tests/, docker-compose.yml)
report/               Project report (Project_Report.pdf), presentation study guide, infographic, and docs/
tests-and-evidence/   QA evidence (QA_Evidence/), QA test suites & Postman collections (qa-tests/), and report screenshots
```

## Quick start
```bash
cd code
./scripts/gen_env.sh            # Windows: .\scripts\gen_env.ps1
docker compose up --build -d
```
Open http://localhost and follow the setup wizard (needs `SETUP_TOKEN` from `.env`). Full guide: `report/docs/INSTALL.md`.
Testing guide and acceptance checklist: `report/docs/TESTING.md`. GitHub workflow: `report/docs/WORKFLOW.md`.

## How a scan stays safe
1. **Authorization gate** (`docs/TARGETS.md`): only approved, unexpired targets can be scanned; loopback, link-local and
   cloud-metadata addresses can never be; the check runs again right before the scanner touches the network.
2. **Plan approval**: Orion proposes a plan from a fixed catalog (rules; an optional AI advisor can only pick the port
   depth from a menu). A person approves it. The AI never runs commands.
3. **Isolated scanner**: its own container, read-only, no host mounts, minimal capabilities, scrubbed environment, no shell.
4. **Evidence only**: findings come from tool output and keep the captured evidence; the score is a fixed formula;
   reports never contain AI-written findings.
5. **Audit log** of every sign-in, approval, scan and change.
