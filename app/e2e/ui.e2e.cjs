// Browser E2E verification for Orion Security Platform across Desktop (1440x900) and Mobile (390x844).
// Run: npm run build && npm run test:e2e
const { chromium } = require("playwright");
const fs = require("fs");
const path = require("path");
const { server, PORT } = require("./mock-server.cjs");

const BASE = `http://localhost:${PORT}`;
const OUT = process.env.SHOTS_DIR || path.join(__dirname, "shots");
fs.mkdirSync(OUT, { recursive: true });

const results = [];
const problems = [];
const ok = (name, cond, extra = "") => {
  results.push([cond ? "PASS" : "FAIL", name, extra]);
  if (!cond) problems.push(name);
};

(async () => {
  await new Promise((r) => server.listen(PORT, r));
  let browser;
  for (const opts of [{ channel: "chrome" }, { channel: "msedge" }, {}]) {
    try { browser = await chromium.launch(opts); break; } catch {}
  }
  if (!browser) throw new Error("No Chromium/Chrome/Edge browser executable available.");
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  const consoleErrors = [];
  page.on("console", (m) => { if (m.type() === "error") consoleErrors.push(m.text()); });
  page.on("pageerror", (e) => consoleErrors.push("PAGEERROR " + e.message));

  const shot = (n) => page.screenshot({ path: `${OUT}/${n}.png` });
  const vis = async (loc, ms = 4500) => {
    try { await loc.first().waitFor({ state: "visible", timeout: ms }); return true; }
    catch { return false; }
  };
  const rowsAre = async (loc, n, ms = 4500) => {
    const t = Date.now();
    while (Date.now() - t < ms) {
      if ((await loc.count()) === n) return true;
      await page.waitForTimeout(100);
    }
    return false;
  };
  const dialog = () => page.getByRole("dialog");
  const dlgTitle = async () => (await dialog().locator("h2").first().textContent()) || "";
  const noHorizontalOverflow = async () =>
    page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1);

  // ---- 1. Login & MFA ----
  await page.goto(BASE + "/");
  await page.getByLabel("Work email or Username").waitFor();
  await shot("01-login");
  ok("login displays Orion mark", await page.getByAltText(/Orion/).first().isVisible());

  await page.getByLabel("Work email or Username").fill("root@acme.com");
  await page.getByLabel("Password").fill("wrong");
  await page.getByRole("button", { name: "Continue" }).click();
  ok("invalid password rejected", await vis(page.getByRole("alert").filter({ hasText: "Invalid credentials" })));

  await page.getByLabel("Password").fill("Adm1n!Passphrase#1");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByText("Verify it's you").waitFor();
  await shot("02-mfa");

  await page.getByLabel(/6-digit code/).fill("000000");
  await page.getByRole("button", { name: "Verify" }).click();
  ok("invalid MFA code rejected", await vis(page.getByRole("alert").filter({ hasText: "Invalid code" })));

  await page.getByLabel(/6-digit code/).fill("123456");
  await page.getByRole("button", { name: "Verify" }).click();

  // ---- 2. Dashboard & Navigation ----
  await page.getByRole("heading", { name: "Dashboard", level: 1 }).waitFor();
  await page.getByText("Exposed File/Directory: /dump.sql").first().waitFor();
  await shot("03-dashboard-dark");

  ok("constellation particle canvas active", await vis(page.locator("canvas.site-constellation-bg")));
  ok("desktop layout has zero horizontal overflow", await noHorizontalOverflow());
  ok("zero Arabic characters rendered on dashboard", !(/[\u0600-\u06FF]/.test(await page.locator("body").innerText())));

  const navItems = [
    "Dashboard & SOC",
    "Scans & AI Pipeline",
    "Scan Reports",
    "Network Topology",
    "Dark Web Threat Intel",
    "OWASP Knowledgebase",
    "Assets & Scope",
    "Executive Reports & Diff",
    "Settings & AI Config",
  ];
  for (const label of navItems) {
    ok(`sidebar item visible: ${label}`, await page.locator("#orion-sidebar").getByRole("button", { name: label, exact: true }).isVisible());
  }
  for (const stat of ["Security score", "Open findings", "Remediation rate", "Running scans", "Authorized targets", "Tracked assets"]) {
    ok(`stat card visible: ${stat}`, await page.locator(".stat", { hasText: stat }).first().isVisible());
  }
  ok("standalone dashboard Alerts panel removed", (await page.locator(".panel-title", { hasText: /^Alerts$/ }).count()) === 0);
  ok("expanded dashboard analytics panels visible",
    await vis(page.getByText("14-Day scan activity & detections")) &&
    await vis(page.getByText("Detections by engine")) &&
    await vis(page.getByText("Highest risk assets"))
  );

  // ---- 3. Top Notifications Bell Popover & Back Stack ----
  await page.locator('[data-testid="notification-bell"]:visible').first().click();
  ok("notification bell popover opens", await vis(page.locator('[data-testid="notification-popover"]')));
  await page.locator('[data-testid="notification-popover"] .notif-item').first().click();
  ok("notification opens Vulnerability Dossier", (await dlgTitle()) === "Vulnerability Dossier");
  await dialog().getByRole("button", { name: "Back" }).click();
  ok("back arrow returns to Alerts list", (await dlgTitle()) === "Alerts");
  await dialog().getByRole("button", { name: "Close" }).click();
  ok("dialog closes cleanly", (await dialog().count()) === 0);

  // ---- 4. New Security Scan Flow (including Web Auth Inputs, Advanced Deep Audit + ETA/Email) ----
  await page.getByRole("button", { name: "New scan" }).click();
  ok("new scan modal opens", (await dlgTitle()) === "New Security Scan");
  await shot("04-new-scan");
  ok("Advanced Deep Audit card is enabled with Deep AI badge",
    (await dialog().getByRole("button", { name: /Network Infrastructure/ }).isEnabled()) &&
    (await dialog().getByRole("button", { name: /Web & AI Pipeline/ }).isEnabled()) &&
    (await dialog().getByRole("button", { name: /Advanced Deep Audit/ }).isEnabled()) &&
    (await dialog().getByText("Deep AI", { exact: true }).isVisible())
  );

  await dialog().getByRole("button", { name: /Web & AI Pipeline/ }).click();
  await dialog().getByLabel("Website URL or hostname").waitFor();
  ok("target authentication inputs hidden cleanly from New Scan UI",
    (await dialog().getByText(/Does this site require authentication\?/).count()) === 0
  );
  await dialog().getByRole("button", { name: "Back" }).click();

  await dialog().getByRole("button", { name: /Advanced Deep Audit/ }).click();
  await dialog().getByLabel(/Advanced scan duration in minutes/).waitFor();
  await dialog().getByRole("button", { name: /20m/ }).click();
  ok("advanced deep audit slider computes variable credits", await vis(dialog().getByText("64 Credits")));
  await dialog().getByRole("button", { name: "Back" }).click();

  await dialog().getByRole("button", { name: /Network Infrastructure/ }).click();
  await dialog().getByLabel(/Network CIDR or device IP/).fill("10.9.9.9");
  await dialog().getByRole("button", { name: /Check target and prepare plan/ }).click();
  await dialog().getByText(/not registered/).waitFor();
  ok("unregistered target prompts authorization with confirm disabled",
    await dialog().getByRole("button", { name: /Confirm authorization and continue/ }).isDisabled()
  );

  await dialog().getByRole("button", { name: "Back" }).click();
  await dialog().getByLabel(/Network CIDR or device IP/).fill("192.168.1.0/24");
  await dialog().getByRole("button", { name: /Check target and prepare plan/ }).click();
  await dialog().getByText(/Nothing runs until approved/).waitFor();
  ok("plan review shows estimated duration & Gmail notification note",
    await vis(dialog().getByText(/Estimated duration:/)) &&
    await vis(dialog().getByText(/root@acme.com/))
  );
  await dialog().getByRole("button", { name: /Approve and start scan/ }).click();

  await page.getByRole("button", { name: /Back to Scans List/ }).waitFor();
  ok("scan tracker renders ETA strip and automatic email notification banner",
    await vis(page.locator('[data-testid="scan-eta-strip"]')) &&
    await vis(page.locator('[data-testid="scan-email-notice"]')) &&
    await vis(page.getByText(/Execution Progress & Pipeline Stages/))
  );
  await shot("05-scan-live-pipeline");

  // ---- 5. Completed Scan on Scans Page = Summary Only -> Redirects to Scan Reports ----
  await page.getByRole("button", { name: /Back to Scans List/ }).click();
  await page.getByText("Office LAN").first().click();
  await page.locator('[data-testid="scan-completion-card"]').waitFor();
  ok("completed scan on Scans page hides inline report tabs and shows View Report CTA",
    (await page.getByRole("tab", { name: /Overview & Synthesis/ }).count()) === 0 &&
    await vis(page.locator('[data-testid="open-scan-reports-btn"]'))
  );
  await page.locator('[data-testid="open-scan-reports-btn"]').click();
  await page.getByRole("tab", { name: /Overview & Synthesis/ }).waitFor();
  ok("View Report button redirects to Scan Reports with full report opened",
    page.url().includes("#/findings/s1") &&
    await vis(page.getByText(/Executive Synthesis/))
  );
  await shot("06-scan-overview");

  await page.getByRole("tab", { name: /Attack Graph & Chains/ }).click();
  ok("graphical attack map SVG renders", await vis(page.locator("svg.attack-svg")));
  ok("convergent causal graph displays chained pivot and impact stages",
    await vis(page.locator("svg.attack-svg").getByText(/STAGE 3 · CHAINED PIVOTS/)) &&
    await vis(page.locator("svg.attack-svg").getByText(/STAGE 4 · TARGET IMPACTS/))
  );
  await page.locator("svg.attack-svg .attack-node-hit").nth(3).hover();
  ok("hovering graph node displays top-right detail card", await vis(page.locator(".map-hover-card")));
  await page.locator("svg.attack-svg .attack-node-hit").nth(3).click();
  await page.mouse.move(10, 10);
  ok("clicking graph node pins top-right detail card even after moving mouse away", await vis(page.locator(".map-hover-card")));
  ok("clicking graph node opens step inspector", await vis(page.getByText(/Step 2 Inspector/)));
  ok("attack graph renders interactive steps", await vis(page.locator(".attack-step-card")));
  await shot("07-attack-graph");
  await page.locator(".workspace-crumb").click();
  ok("clicking outside graph unpins node and closes inspector",
    (await page.locator(".map-hover-card").count()) === 0 &&
    (await page.getByText(/Step 2 Inspector/).count()) === 0
  );
  const dragNode = page.locator("svg.attack-svg .attack-node-hit").nth(3);
  await dragNode.scrollIntoViewIfNeeded();
  const beforeTf = await dragNode.getAttribute("transform");
  const box = await dragNode.boundingBox();
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.down();
  await page.mouse.move(box.x + box.width / 2 + 110, box.y + box.height / 2 - 45, { steps: 6 });
  await page.mouse.up();
  const afterTf = await dragNode.getAttribute("transform");
  ok("dragging graph node repositions it freely and exposes reset layout",
    beforeTf !== afterTf && await vis(page.getByRole("button", { name: "Reset node positions" }))
  );
  await page.getByRole("button", { name: "Reset node positions" }).click();

  await page.locator('.workspace-actions button[aria-label="Install Orion App"]').click();
  ok("install desktop/mobile app modal opens cleanly", await vis(page.getByText(/Install Orion as a Desktop or Mobile App/)));
  await page.keyboard.press("Escape");

  await page.getByRole("tab", { name: /Target Recon & Surface Intel/ }).click();
  ok("target recon header and tech stack render", await vis(page.getByText(/Target Recon & Surface Intelligence/)));
  await page.getByRole("tab", { name: /Ports \(/ }).click();
  await shot("08-target-recon");

  await page.getByRole("tab", { name: /Vulnerabilities/ }).click();
  await page.locator("table.t tbody tr").first().click();
  await page.getByRole("button", { name: /Back to Scan Report/ }).waitFor();
  ok("finding dossier displays CVSS vector chips", await rowsAre(page.locator(".cvss-chip"), 8));
  const analysisText = await page.locator("main").innerText();
  ok("finding technical analysis strips raw markdown markers",
    analysisText.includes("Direct HTTP probe returned status 200") &&
    !analysisText.includes("### Vulnerability Location") &&
    !analysisText.includes("**Target URL**")
  );
  await page.locator(".cvss-chip").nth(2).click();
  await shot("09a-finding-analysis");
  ok("ghost copilot reacts with scared mood on critical finding dossier",
    await vis(page.locator('button[aria-label="Open AI Security Copilot"][data-mood="scared"]'))
  );
  await page.getByRole("tab", { name: /Proof of Concept/ }).click();
  await page.getByRole("button", { name: "Captured Evidence" }).click();
  ok("PoC HTTP evidence visible cleanly", await vis(page.locator("pre.workbench-body")));
  await page.getByRole("button", { name: "cURL & Python PoC" }).click();
  ok("PoC replay scripts tab renders tailored cURL and Python", (await page.locator("pre.workbench-body").count()) === 2);
  await page.getByRole("button", { name: "Screenshots (3)" }).click();
  ok("PoC screenshots tab displays 3 visual proof captures", await rowsAre(page.locator('button img[alt*="1."], button img[alt*="2."], button img[alt*="3."], img[alt*="Live Target"], img[alt*="HTTP Request"], img[alt*="Server Response"]'), 3));
  await shot("09b-finding-poc");
  await page.getByRole("tab", { name: /Remediation & Code/ }).click();
  ok("remediation code comparison visible", await vis(page.locator(".code-diff-grid")));
  await shot("09-finding-dossier");
  await page.getByRole("tab", { name: /Advisories & CWE/ }).click();
  ok("advisories and sightings table visible", await vis(page.getByText(/Detection Sightings Timeline/)));
  await shot("09d-finding-advisories");

  // ---- 5b. Scan Reports & Dossiers ----
  await page.getByRole("button", { name: /Back to Scan Report/ }).click();
  await page.getByRole("button", { name: /Back to Reports Library/ }).waitFor();
  await page.getByRole("button", { name: /Back to Reports Library/ }).click();
  await page.getByRole("heading", { name: /Scan Reports & Dossiers/, level: 1 }).waitFor();
  ok("scan reports lists completed reports", (await page.locator(".report-card").count()) === 3);
  await shot("09c-scan-reports");

  // ---- 6. Network Topology ----
  await page.getByRole("button", { name: "Network Topology", exact: true }).click();
  await page.locator(".tile").first().click();
  await page.locator("svg.map-svg").waitFor();
  ok("network map draws 6 devices", (await page.locator("svg.map-svg g.node").count()) === 6);
  await page.locator("svg.map-svg g.node").nth(2).click();
  ok("node selection displays device info", await vis(page.getByText("Open TCP Ports", { exact: true })));
  await shot("10-network-map");
  await page.getByRole("button", { name: /All Topologies/ }).click();
  await page.locator(".tile").first().waitFor();
  await page.getByRole("tab", { name: /Web & App Attack Topologies/ }).click();
  await page.locator("svg.attack-svg").waitFor();
  ok("web attack graph explorer renders in graphical topology", await vis(page.locator("svg.attack-svg")));

  // ---- 7. Dark Web Threat Intel ----
  await page.getByRole("button", { name: "Dark Web Threat Intel", exact: true }).click();
  await page.getByRole("button", { name: "test@gmail.com" }).click();
  ok("breach intelligence loads verdict", await vis(page.getByText(/Exposed credentials detected/)));
  await shot("11-threat-intel");

  // ---- 8. OWASP Knowledgebase & Live NVD Lookup ----
  await page.getByRole("button", { name: "OWASP Knowledgebase", exact: true }).click();
  await page.getByLabel("Search NIST NVD CVE database").fill("CVE-2021-44228");
  await page.getByRole("button", { name: /Lookup NVD/ }).click();
  ok("live NVD lookup renders CVSS score, vector, CISA KEV & EPSS",
    await vis(page.getByText("CVSS 10.0")) &&
    await vis(page.getByText("CISA KEV Exploited")) &&
    await vis(page.getByText("EPSS 97.6%"))
  );
  await page.getByRole("button", { name: /SQL Injection Prevention/ }).waitFor();
  await page.getByRole("button", { name: /SQL Injection Prevention/ }).click();
  ok("knowledgebase expands and loads detail code comparison",
    await vis(page.getByText(/Hardened Implementation/)) &&
    await vis(page.locator(".code-diff-grid"))
  );
  await shot("12-knowledgebase");

  // ---- 9. Assets & Scope ----
  await page.getByRole("button", { name: "Assets & Scope", exact: true }).click();
  ok("assets listed cleanly", await rowsAre(page.locator("table.t tbody tr"), 6));
  await shot("13-assets");
  await page.getByRole("tab", { name: /Authorized targets/ }).click();
  ok("authorized targets list approve action", await vis(page.getByRole("button", { name: "Approve" })));

  // ---- 10. Executive Reports & Scan Diff ----
  await page.getByRole("button", { name: "Executive Reports & Diff", exact: true }).click();
  await page.locator("table.t tbody tr").first().waitFor();
  ok("executive reports table populated", (await page.locator("table.t tbody tr").count()) === 3);
  await page.getByRole("tab", { name: /Scan Diff/ }).click();
  await page.locator("#scan-a").selectOption("s1");
  await page.locator("#scan-b").selectOption("s4");
  await page.getByRole("button", { name: /Compare Scans/ }).click();
  ok("scan diff compares and displays delta tiles", await vis(page.getByText(/Resolved Vulnerabilities/)));
  await shot("14-reports-diff");

  // ---- 10b. Delete Scan & Report ----
  await page.getByRole("button", { name: "Scan Reports", exact: true }).click();
  await page.getByRole("heading", { name: /Scan Reports & Dossiers/, level: 1 }).waitFor();
  await page.getByLabel("Delete scan s3").click();
  await page.getByLabel("Confirm delete scan s3").click();
  await rowsAre(page.locator(".report-card"), 2);
  ok("deleting a scan removes it and its report card from Scan Reports", (await page.locator(".report-card").count()) === 2);

  // ---- 11. Settings, UpgradeModal, Appearance Light/Dark + Reload Persistence ----
  await page.getByRole("button", { name: "Settings & AI Config", exact: true }).click();
  await page.getByText("Subscription & Credit Quotas").waitFor();
  await shot("15-settings-dark");

  await page.getByRole("button", { name: /View Plans & Upgrade/ }).click();
  ok("upgrade modal renders 4 plans", (await dlgTitle()) === "Subscription Plans & Credit Quotas" && await vis(dialog().getByText("Free Starter")));
  await page.keyboard.press("Escape");

  await page.getByRole("button", { name: /Light mode/ }).click();
  ok("light mode applies", (await page.locator("html").getAttribute("data-theme")) === "light");
  await page.getByRole("button", { name: "Dashboard & SOC", exact: true }).click();
  await page.getByRole("heading", { name: "Dashboard", level: 1 }).waitFor();
  await shot("16-dashboard-light");
  await page.reload();
  await page.getByRole("heading", { name: "Dashboard", level: 1 }).waitFor();
  ok("light theme and session survive reload", (await page.locator("html").getAttribute("data-theme")) === "light");
  const hasStoredToken = await page.evaluate(() => Boolean(localStorage.getItem("orion.token")));
  const tab2 = await page.context().newPage();
  await tab2.goto(BASE);
  ok("persistent session survives opening a new tab via localStorage",
    hasStoredToken && await vis(tab2.getByRole("heading", { name: "Dashboard", level: 1 }))
  );
  await tab2.close();

  // Switch back to Dark mode for remaining verification
  await page.getByRole("button", { name: "Settings & AI Config", exact: true }).click();
  await page.getByRole("button", { name: /Dark mode/ }).click();

  // ---- 12. AI Security Copilot Widget (Interactive Ghost Mood + Roaming Screen Scanner) ----
  ok("ghost copilot mascot button renders", await vis(page.locator('button[aria-label="Open AI Security Copilot"] svg.ghost-svg')));
  await page.getByRole("button", { name: "Open AI Security Copilot" }).click();
  ok("Analyze Screen button is disabled outside Scan Reports & Findings",
    await page.getByRole("button", { name: /Analyze Screen \(Reports \/ Vulns Only\)/ }).isDisabled()
  );
  await page.getByText(/What is the highest priority vulnerability/).click();
  ok("AI copilot responds with English remediation advice", await vis(page.getByText(/Prioritize remediating the Exposed/)));
  await page.getByRole("button", { name: "Close AI Copilot" }).click();

  await page.getByRole("button", { name: "Scan Reports", exact: true }).click();
  await page.locator(".report-card .report-title-btn").first().click();
  await page.getByRole("tab", { name: /Overview & Synthesis/ }).waitFor();
  ok("ghost copilot displays stressed/scared state inside high-risk scan report",
    await vis(page.locator('button[aria-label="Open AI Security Copilot"][data-mood="scared"]'))
  );
  await page.getByRole("button", { name: "Open AI Security Copilot" }).click();
  await page.getByRole("button", { name: /Analyze Scan Report Screen/ }).click();
  ok("ghost copilot roams screen with magnifying glass overlay",
    await vis(page.locator('[data-testid="ghost-roaming-overlay"]'))
  );
  await page.getByRole("region", { name: "AI Security Copilot" }).waitFor({ state: "visible", timeout: 15000 });
  ok("ghost copilot finishes roaming scan and posts analysis",
    await vis(page.getByText(/Analyze screen:/))
  );
  await vis(page.locator(".ai-chat-messages"));
  ok("AI copilot chat messages wrap cleanly with zero horizontal overflow",
    await page.evaluate(() => {
      const el = document.querySelector(".ai-chat-messages");
      return Boolean(el && el.scrollWidth <= el.clientWidth + 2);
    })
  );
  await page.getByRole("button", { name: "Close AI Copilot" }).click();

  // ---- 13. SuperAdmin Login: Users + Platform & Members ----
  await page.getByRole("button", { name: /Sign out/ }).click();
  await page.getByLabel("Work email or Username").waitFor();
  await page.getByLabel("Work email or Username").fill("owner");
  await page.getByLabel("Password").fill("Adm1n!Passphrase#1");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByText("Verify it's you").waitFor();
  await page.getByLabel(/6-digit code/).fill("123456");
  await page.getByRole("button", { name: "Verify" }).click();

  await page.getByRole("button", { name: "Platform & Members", exact: true }).waitFor();
  await page.getByRole("button", { name: "Settings & AI Config", exact: true }).click();
  ok("superadmin sees Users and roles", await rowsAre(page.locator("select[aria-label^='Role of']"), 3));

  await page.getByRole("button", { name: "Platform & Members", exact: true }).click();
  await page.getByText("Platform Administration").waitFor();
  await shot("17-platform-admin");
  await page.getByRole("button", { name: "Bonus" }).first().click();
  ok("bonus grant modal opens cleanly", (await dlgTitle()) === "Grant Bonus Credits");
  await dialog().getByRole("button", { name: /Grant Credits/ }).click();
  ok("bonus grant toast confirms", await vis(page.getByText(/Granted \+100 bonus credits/)));

  await page.getByRole("tab", { name: /Platform Settings/ }).click();
  await page.getByText("Credit Pricing & Deep Audit Limits").waitFor();
  await page.getByRole("button", { name: /Save All Platform Settings/ }).click();
  ok("platform settings saves cleanly", await vis(page.getByText(/Platform configuration saved/)));
  await page.getByRole("tab", { name: /Audit Log/ }).click();
  await page.getByText("platform.settings_updated").waitFor();
  ok("audit log shows platform settings change", await vis(page.getByText("platform.settings_updated")));

  // ---- 14. Mobile Responsive Check (390x844) ----
  await page.setViewportSize({ width: 390, height: 844 });
  await page.locator(".mobile-topbar").waitFor({ state: "visible" });
  ok("mobile topbar visible at 390x844", await page.locator(".mobile-topbar").isVisible());
  await page.getByRole("button", { name: "Open navigation menu" }).click();
  ok("mobile drawer opens", await vis(page.locator("#orion-sidebar.open")));
  await page.waitForTimeout(300);
  await shot("18-mobile-drawer");
  await page.getByRole("button", { name: "Dashboard & SOC", exact: true }).click();
  await page.getByRole("heading", { name: "Dashboard", level: 1 }).waitFor();
  await shot("19-mobile-dashboard");
  ok("mobile dashboard zero horizontal overflow", await noHorizontalOverflow());

  await page.getByRole("button", { name: "Open navigation menu" }).click();
  await page.getByRole("button", { name: "Scans & AI Pipeline", exact: true }).click();
  await page.getByText("Office LAN").first().click();
  await page.locator('[data-testid="scan-completion-card"]').waitFor();
  await shot("20-mobile-scan-detail");
  ok("mobile scan completion summary zero horizontal overflow", await noHorizontalOverflow());

  const realErrors = consoleErrors.filter((e) => !/favicon|WebSocket|ws:\/\/|status of (401|422)/i.test(e));
  ok("zero console or runtime page errors", realErrors.length === 0, realErrors.join(" | ").slice(0, 400));

  console.log(results.map((r) => `${r[0]}  ${r[1]}${r[2] ? "  -> " + r[2] : ""}`).join("\n"));
  console.log(`\n${results.filter((r) => r[0] === "PASS").length} passed, ${problems.length} failed`);

  await browser.close();
  server.close();
  process.exit(problems.length ? 1 : 0);
})().catch(async (e) => {
  console.log("TEST CRASHED:", e.message.split("\n").slice(0, 6).join("\n"));
  process.exit(2);
});
