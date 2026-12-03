# Testing Orion

| What | How | Needs |
|---|---|---|
| Backend logic + API (about 125 tests) | `docker compose run --rm --no-deps -v "${PWD}\tests:/srv/tests:ro" api python -m pytest -p no:cacheprovider /srv/tests -q` | Docker |
| UI in a real browser (54 checks, mock API) | `cd app && npm install && npm run build && npx playwright install chromium && npm run test:e2e` | Node 22 |
| Whole stack | `docker compose up --build -d`, open http://localhost | Docker |
| CI (all of the above + smoke test) | push a branch; see the Actions tab | GitHub |

## Manual acceptance checklist (about 15 minutes)
1. First visit shows the setup wizard; wrong setup token is refused; creating the Admin works once.
2. Sign in: wrong password fails; correct password asks for the second factor; set up an authenticator app; save codes.
3. Sign out/in with the 6-digit code; try a recovery code once (it must not work twice).
4. Settings: switch Light/Dark mode and reload (it must stick). Add an Analyst and a Viewer; sign in as each
   (forced password change + 2FA setup). Viewer: no "New scan" button, cannot approve anything.
5. Assets > Authorized targets: add your lab network (e.g. 192.168.x.0/24). Try 127.0.0.1 and 169.254.169.254: both refused.
6. New scan > Network > your range: review the plan, approve. Progress moves; scan finishes; findings appear.
7. Dashboard shows score, counts, donut, last scans and alerts; click each title: a window opens; click an item
   for details; the back arrow returns to the list; X closes.
8. Network Map: click the network square: devices appear with icons; click one.
9. Findings: pick the target; filter by severity/status; mark one solved; re-scan and see it reopen.
10. Reports: view the HTML report and download the CSV; every finding shows the tool's evidence.
11. As Admin revoke the target; a new scan of it must be refused.
12. Try a public web target as Analyst: it waits for Admin approval; approve it as Admin; run a Web scan.
Only scan networks and sites you own or are explicitly authorized to test.
