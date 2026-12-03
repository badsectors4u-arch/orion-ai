# Installing Orion

Orion has two parts: the **server** (Docker, runs on a host that can reach the networks you want to assess) and the
**desktop client** (or any browser) that analysts use.

## 1. Server (Linux recommended; Windows/Mac work for evaluation)
Requirements: Docker with Compose v2, 4 GB RAM, network access from the host to the targets.

```bash
git clone https://github.com/badsectors4u-arch/orion.ai.git && cd orion.ai
./scripts/gen_env.sh                    # Windows: .\scripts\gen_env.ps1  (creates .env with random secrets)
docker compose up --build -d
```
Open `http://<server>/`. The first visit shows the **setup wizard**: enter `SETUP_TOKEN` (from `.env`), your
organization and the first Admin. Then sign in and set up two-factor (FaceID/device or an authenticator app) and save
the recovery codes.

**Scanning the real network from Linux** (raw SYN scans, MAC vendor data):
`docker compose -f docker-compose.yml -f docker-compose.linux.yml up --build -d`
On Windows/Mac the scanner runs inside Docker's network: TCP connect scans of reachable addresses still work.

## 2. HTTPS and FaceID
FaceID / Windows Hello / security keys (WebAuthn) require **https** and a real host name (not an IP address):
put a TLS terminator (or your own certificate in nginx) in front, then in `.env` set
`WEBAUTHN_RP_ID=orion.company.local` and `WEBAUTHN_ORIGINS=https://orion.company.local` and restart the `api` service.
Without https the authenticator app and recovery codes still work.

## 3. Desktop client (optional)
See `desktop/README.md`: `cd desktop && npm install && npm run dist`, install the result, enter the server address once.

## 4. Optional AI advisor
In `.env`: `AI_PROVIDER=groq` + `GROQ_API_KEY=...` (or `ollama` + `OLLAMA_BASE_URL`). It only suggests how many ports to
scan from a fixed menu (never sees IPs or results, never runs anything). Every plan is shown to you for approval.

## 5. Day-to-day
1. **Assets > Authorized targets > Add target**: register the network (CIDR) or site you are authorized to test.
   Internal ranges are approved on your recorded confirmation; public targets wait for an Admin.
2. **New scan**: pick Network or Web, enter the target, review the plan, approve. Watch it on **Scans**.
3. Review **Findings** (per target history, filter by severity/status), the **Network Map**, and download a **Report**.
