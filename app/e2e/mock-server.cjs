// Mock Orion API for E2E verification across desktop and mobile flows.
const http = require("http");
const fs = require("fs");
const path = require("path");

const ROOT = process.env.UI_DIR || path.join(__dirname, "..", "dist");
const PERMS = [
  "dashboard:read", "scans:read", "findings:read", "assets:read", "network:read",
  "reports:read", "audit:read", "targets:read", "scans:run", "scans:cancel",
  "targets:manage", "findings:triage", "reports:create", "users:manage",
  "settings:manage", "agents:manage", "targets:approve",
];

const now = Date.now();
const iso = (ms) => new Date(now - ms).toISOString();

const rootUser = {
  id: "u1",
  email: "root@acme.com",
  username: "root",
  role: "admin",
  plan: "free",
  is_super_admin: false,
  ai_model: "deepseek/deepseek-v4.1-flash",
  is_active: true,
  must_change_password: false,
  created_at: iso(9e9),
  last_login: iso(1e6),
  permissions: PERMS,
  organization: "Acme Corp",
};

const ownerUser = {
  id: "u0",
  email: "badsectors4u@gmail.com",
  username: "owner",
  role: "admin",
  plan: "enterprise",
  is_super_admin: true,
  ai_model: "deepseek/deepseek-v4.1-flash",
  is_active: true,
  must_change_password: false,
  created_at: iso(9e9),
  last_login: iso(5e5),
  permissions: PERMS,
  organization: "Orion Platform",
};

const planTemplate = (k) => ({
  source: "rules",
  note: "",
  options: { top_ports: 200 },
  steps: k === "web"
    ? [
        { id: "web_http", tool: "orion-web", title: "Check HTTP security headers, cookies and redirects", description: "Read-only GET requests to the authorized host." },
        { id: "web_tls", tool: "orion-web", title: "Inspect the TLS certificate and protocol", description: "Reads the certificate and negotiated TLS version." },
      ]
    : [
        { id: "net_discovery", tool: "nmap", title: "Find live hosts", description: "Ping and TCP probes." },
        { id: "net_services", tool: "nmap", title: "Detect open ports and services", description: "TCP connect scan with service detection." },
        { id: "net_classify", tool: "orion", title: "Identify devices and build the network map", description: "Classify each host." },
      ],
});

const counts = { critical: 1, high: 2, medium: 2, low: 1, info: 0 };

let scans = [
  {
    id: "s1",
    kind: "network",
    target: "192.168.1.0/24",
    name: "Office LAN",
    status: "success",
    progress: 100,
    current_step: "Done",
    plan: planTemplate("network"),
    created_by: "root",
    approved_by: "root",
    created_at: iso(3e6),
    started_at: iso(3e6),
    finished_at: iso(2.8e6),
    error: "",
    score: 76,
    risk_score: 82,
    host_count: 3,
    finding_counts: counts,
    target_id: "t1",
    tools_used: ["nmap", "nuclei", "deep_hunter"],
    ai_analysis: {
      summary: "Identified critical secret exposure and permissive internal management ports across the assessed subnet.",
      top_recommendations: [
        "Block external and unauthenticated HTTP access to hidden dotfiles such as /.env.",
        "Restrict legacy Telnet and Redis services behind private VPN subnets.",
      ],
    },
    hosts: [
      { ip: "192.168.1.1", hostname: "gw.lan", ports: [{ port: 23, proto: "tcp", service: "telnet", version: "BusyBox" }, { port: 443, proto: "tcp", service: "https", version: "nginx 1.24" }] },
      { ip: "192.168.1.30", hostname: "db-01.lan", ports: [{ port: 6379, proto: "tcp", service: "redis", version: "7.0" }, { port: 80, proto: "tcp", service: "http", version: "nginx" }] },
    ],
    raw_results: {
      recon: {
        ip: "192.168.1.1",
        tech_fingerprint: { server: "nginx/1.24.0", framework: "Express" },
        dns_records: [{ type: "A", value: "192.168.1.1", ttl: 300 }],
        subdomains: [{ host: "gw.lan", ip: "192.168.1.1", status: "Alive" }],
        security_headers: { "strict-transport-security": "max-age=31536000" },
      },
    },
  },
  {
    id: "s2",
    kind: "web",
    target: "https://example.com",
    name: "Web Portal Live",
    status: "running",
    progress: 45,
    current_step: "Checking HTTP security headers and cookies",
    plan: planTemplate("web"),
    created_by: "alice",
    approved_by: "alice",
    created_at: iso(2e5),
    started_at: iso(1.9e5),
    finished_at: null,
    error: "",
    score: null,
    risk_score: null,
    host_count: 0,
    finding_counts: {},
    target_id: "t2",
  },
  {
    id: "s3",
    kind: "network",
    target: "10.9.0.0/24",
    name: "Staging Subnet",
    status: "failed",
    progress: 20,
    current_step: "",
    plan: planTemplate("network"),
    created_by: "alice",
    approved_by: "alice",
    created_at: iso(8e6),
    started_at: iso(8e6),
    finished_at: iso(7.9e6),
    error: "nmap failed: host unreachable",
    score: null,
    risk_score: null,
    host_count: 0,
    finding_counts: {},
    target_id: "t1",
  },
  {
    id: "s4",
    kind: "web",
    target: "https://portal.example.com",
    name: "Customer Web Portal",
    status: "success",
    progress: 100,
    current_step: "Done",
    plan: planTemplate("web"),
    created_by: "root",
    approved_by: "root",
    created_at: iso(6e6),
    started_at: iso(6e6),
    finished_at: iso(5.5e6),
    error: "",
    score: 84,
    risk_score: 36,
    host_count: 1,
    finding_counts: { critical: 0, high: 1, medium: 1, low: 1, info: 0 },
    target_id: "t2",
    tools_used: ["katana", "nuclei", "dalfox"],
    raw_results: {
      recon: {
        ip: "93.184.216.34",
        tech_fingerprint: { server: "Cloudflare", framework: "Next.js" },
        dns_records: [{ type: "A", value: "93.184.216.34", ttl: 300 }],
        subdomains: [{ host: "portal.example.com", ip: "93.184.216.34", status: "Alive" }],
        security_headers: { "strict-transport-security": "max-age=31536000" },
      },
    },
  },
];

const mkFinding = (id, sev, title, asset, port, st = "open", tool = "nmap", cve = null) => ({
  id,
  target_id: "t1",
  asset,
  port,
  severity: sev,
  title,
  description: "Service exposure or configuration weakness allows unauthorized network access or secret disclosure.",
  evidence: `${tool} reported ${asset}:${port}/tcp open; verified endpoint response on ${asset}.`,
  remediation: "Restrict network exposure via firewall policy and disable unauthenticated access.",
  tool,
  cve,
  status: st,
  status_note: "",
  status_at: null,
  first_seen: iso(3e6),
  last_seen: iso(2.8e6),
  last_scan_id: "s1",
});

let findings = [
  {
    ...mkFinding("f1", "critical", "Exposed File/Directory: /dump.sql", "192.168.1.1", 443, "open", "http", "CWE-89"),
    description:
      "### Vulnerability Location\n" +
      "- **Target URL**: `https://192.168.1.1/`\n" +
      "- **Vulnerable Component / Parameter**: `Network / Application Endpoint`\n" +
      "- **Protocol & Port**: `http` / Port 443\n\n" +
      "### Exploitation Proof & Payload\n" +
      "- **Tested Payload / Indicator**: `Automated scanner diagnostic signature verification`\n" +
      "- **Verification Vector**: Automated Security Audit Probe\n" +
      "- **CVSS v3.1 Vector String**: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`\n\n" +
      "### Technical Analysis & Vulnerability Mechanics\n" +
      "Direct HTTP probe returned status 200 for path: https://192.168.1.1/dump.sql\n\n" +
      "### Threat Severity & CVSS v3.1 Scoring\n" +
      "- **CVSS v3.1 Unified Base Score**: **9.8 (Critical)**\n" +
      "- **Authoritative Taxonomy**: **CWE-552**\n" +
      "- **Impact Assessment**: May permit unauthorized database schema download and credential disclosure.",
    evidence:
      "- **Tested Payload / Indicator**: `GET /dump.sql`\n" +
      "- **Verification Vector**: Automated HTTP Probe returned 200 OK\n" +
      "- **CVSS v3.1 Vector String**: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`",
  },
  mkFinding("f2", "high", "Telnet service exposed", "192.168.1.1", 23, "open", "nmap"),
  mkFinding("f3", "high", "Redis exposed", "192.168.1.30", 6379, "open", "nmap"),
  mkFinding("f4", "medium", "SMB file sharing exposed", "192.168.1.20", 445, "open", "nmap"),
  mkFinding("f5", "medium", "Remote Desktop (RDP) exposed", "192.168.1.20", 3389, "open", "nmap"),
  mkFinding("f6", "low", "Web service without HTTPS", "192.168.1.30", 80, "solved", "orion-web"),
];

const hist = Array.from({ length: 30 }, (_, i) => {
  const d = new Date(now - (29 - i) * 864e5).toISOString().slice(0, 10);
  return { date: d, score: i < 12 ? null : i < 20 ? 61 + (i - 12) * 2 : 76 };
});

const alerts = [
  { id: "f:f1", type: "finding", severity: "critical", title: "Exposed File/Directory: /dump.sql", asset: "192.168.1.1:443", time: iso(2.8e6), finding_id: "f1" },
  { id: "f:f2", type: "finding", severity: "high", title: "Telnet service exposed", asset: "192.168.1.1:23", time: iso(2.8e6), finding_id: "f2" },
  { id: "s:s3", type: "scan_failed", severity: "medium", title: "Scan failed", asset: "10.9.0.0/24", time: iso(7.9e6), scan_id: "s3", detail: "nmap failed" },
];

let targets = [
  { id: "t1", kind: "network", value: "192.168.1.0/24", name: "Office LAN", include_subdomains: false, scope_class: "private", status: "approved", approval_basis: "auto_private", attested_by: "u2", attested_by_name: "alice", attested_at: iso(9e6), attestation_note: "", approved_by: "u2", approved_by_name: "alice", approved_at: iso(9e6), expires_at: new Date(now + 150 * 864e5).toISOString(), ended_reason: "", created_at: iso(9e6) },
  { id: "t2", kind: "web", value: "example.com", name: "", include_subdomains: true, scope_class: "public", status: "approved", approval_basis: "admin", attested_by: "u1", attested_by_name: "root", attested_at: iso(5e6), attestation_note: "Contract 4471", approved_by: "u1", approved_by_name: "root", approved_at: iso(5e6), expires_at: new Date(now + 100 * 864e5).toISOString(), ended_reason: "", created_at: iso(5e6) },
  { id: "t3", kind: "web", value: "shop.example.org", name: "", include_subdomains: false, scope_class: "public", status: "pending", approval_basis: null, attested_by: "u2", attested_by_name: "alice", attested_at: iso(1e6), attestation_note: "Signed pentest agreement #88", approved_by: null, approved_by_name: "", approved_at: null, expires_at: null, ended_reason: "", created_at: iso(1e6) },
];

const nodes = [
  { id: "192.168.1.1", ip: "192.168.1.1", label: "gw.lan", type: "router", vendor: "TP-Link Technologies", os: "", ports: [23, 443], role: "gateway", worst_severity: "critical", open_findings: 2 },
  { id: "192.168.1.20", ip: "192.168.1.20", label: "192.168.1.20", type: "workstation", vendor: "", os: "Windows 10", ports: [445, 3389], worst_severity: "medium", open_findings: 2 },
  { id: "192.168.1.30", ip: "192.168.1.30", label: "192.168.1.30", type: "server", vendor: "", os: "Linux", ports: [22, 80, 6379], worst_severity: "high", open_findings: 1 },
  { id: "192.168.1.40", ip: "192.168.1.40", label: "printer-2", type: "printer", vendor: "HP", os: "", ports: [9100], worst_severity: null, open_findings: 0 },
  { id: "192.168.1.41", ip: "192.168.1.41", label: "cam-lobby", type: "camera", vendor: "Hikvision", os: "", ports: [554], worst_severity: null, open_findings: 0 },
  { id: "192.168.1.50", ip: "192.168.1.50", label: "192.168.1.50", type: "unknown", vendor: "", os: "", ports: [], worst_severity: null, open_findings: 0 },
];

let plans = [
  { id: "free", name: "Free Starter", price_monthly: 0, price_yearly: 0, credits_limit: 100, scan_limit: 100, description: "Core surface visibility and monthly credits.", features: { engines: ["nmap", "nuclei"], deep_hunter: false, attack_graph: true, max_advanced_minutes: 7 }, is_active: true },
  { id: "starter", name: "Pro Pentester", price_monthly: 49, price_yearly: 490, credits_limit: 500, scan_limit: 500, description: "Full 19-engine pipeline with AI Deep Hunter verification.", features: { engines: ["all"], deep_hunter: true, attack_graph: true, max_advanced_minutes: 15 }, is_active: true },
  { id: "pro", name: "Security Team", price_monthly: 149, price_yearly: 1490, credits_limit: 2000, scan_limit: 2000, description: "Collaborative workflows, attack graphs, and PDF dossiers.", features: { engines: ["all"], deep_hunter: true, attack_graph: true, max_advanced_minutes: 30 }, is_active: true },
  { id: "enterprise", name: "Enterprise", price_monthly: 399, price_yearly: 3990, credits_limit: 999999, scan_limit: 999999, description: "Unlimited assessments and dedicated SLA controls.", features: { engines: ["all"], deep_hunter: true, attack_graph: true, max_advanced_minutes: 30 }, is_active: true },
];

let members = [
  { id: "u0", username: "owner", email: "badsectors4u@gmail.com", organization: "Orion Platform", plan_id: "enterprise", plan_name: "Enterprise", scans_count: 14, credits_used: 0, credits_limit: 999999, credits_remaining: 999999, bonus_credits: 0, scan_limit: 999999, scans_remaining: 999999, bonus_scans: 0, is_active: true, is_super_admin: true },
  { id: "u1", username: "root", email: "root@acme.com", organization: "Acme Corp", plan_id: "free", plan_name: "Free Starter", scans_count: 2, credits_used: 15, credits_limit: 100, credits_remaining: 85, bonus_credits: 0, scan_limit: 100, scans_remaining: 85, bonus_scans: 0, is_active: true, is_super_admin: false },
  { id: "u2", username: "alice", email: "alice@acme.com", organization: "Acme Corp", plan_id: "starter", plan_name: "Pro Pentester", scans_count: 18, credits_used: 140, credits_limit: 550, credits_remaining: 410, bonus_credits: 50, scan_limit: 550, scans_remaining: 410, bonus_scans: 50, is_active: true, is_super_admin: false },
];

let platformSettings = {
  network_scan_credits: 5,
  standard_scan_credits: 10,
  advanced_base_credits: 4,
  advanced_credits_per_min: 3,
  min_advanced_minutes: 7,
  max_advanced_minutes: 30,
  allow_public_registration: true,
  require_target_approval_public: true,
  session_timeout_minutes: 60,
  max_failed_logins: 5,
  global_rate_limit_rps: 25,
  max_concurrent_scans: 4,
  enable_playwright_dom_xss: true,
  enable_ai_deep_hunter: true,
  maintenance_mode: false,
  email_notifications_enabled: true,
  smtp_sender_name: "Orion Security",
  webhook_url: "",
};

let mockAuditLogs = [
  { id: "al1", action: "login.success", detail: "2fa:totp", ip: "127.0.0.1", username: "root", organization: "Acme Corp", created_at: iso(1e6) },
  { id: "al2", action: "scan.approved", detail: "network:192.168.1.0/24", ip: "127.0.0.1", username: "root", organization: "Acme Corp", created_at: iso(2e6) },
];

const kbArticles = [
  {
    id: "kb-sqli",
    title: "SQL Injection Prevention",
    cwe_id: "CWE-89",
    severity: "critical",
    description: "Prevent arbitrary database execution by separating SQL code structure from user-controlled query parameters.",
    vulnerable_code: 'const q = "SELECT * FROM users WHERE email = \'" + email + "\'";\ndb.query(q);',
    remediation_code: 'const rows = await db.query("SELECT * FROM users WHERE email = $1", [email]);',
    references: ["https://owasp.org/Top10/A03_2021-Injection/"],
  },
  {
    id: "kb-xss",
    title: "Cross-Site Scripting (XSS)",
    cwe_id: "CWE-79",
    severity: "high",
    description: "Encode untrusted values before DOM insertion and enforce a strict Content-Security-Policy header.",
    vulnerable_code: "element.innerHTML = userBio;",
    remediation_code: "element.textContent = userBio;",
    references: ["https://owasp.org/www-community/attacks/xss/"],
  },
];

let currentTokenUser = rootUser;
const sessionUsers = { "tok-root": rootUser, "tok-owner": ownerUser };
const mfaTokens = {};

const send = (res, code, obj) => {
  res.writeHead(code, { "Content-Type": "application/json" });
  res.end(JSON.stringify(obj));
};

const mime = {
  ".js": "text/javascript",
  ".css": "text/css",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".html": "text/html",
};

const getAuthUser = (req) => {
  const hdr = req.headers.authorization || "";
  const tok = hdr.startsWith("Bearer ") ? hdr.slice(7) : "";
  return sessionUsers[tok] || currentTokenUser;
};

const server = http.createServer((req, res) => {
  const url = new URL(req.url, "http://x");
  const p = url.pathname;
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    const j = body ? JSON.parse(body) : {};
    if (!p.startsWith("/api/")) {
      const f = path.join(ROOT, p === "/" ? "index.html" : p);
      if (fs.existsSync(f)) {
        res.writeHead(200, { "Content-Type": mime[path.extname(f)] || "application/octet-stream" });
        return fs.createReadStream(f).pipe(res);
      }
      res.writeHead(404);
      return res.end();
    }

    const m = req.method;
    const a = p.slice(4);
    const activeUser = getAuthUser(req);

    if (a === "/setup/status") return send(res, 200, { initialized: global.INIT !== false });
    if (a === "/auth/login") {
      if (j.password !== "Adm1n!Passphrase#1") return send(res, 401, { detail: "Invalid credentials." });
      const acct = String(j.account || j.username || j.email || "").toLowerCase();
      const u = (acct === "owner" || acct === "badsectors4u@gmail.com") ? ownerUser : rootUser;
      const mfaTok = "mfa-" + u.username;
      mfaTokens[mfaTok] = u;
      return send(res, 200, { mfa_required: true, mfa_token: mfaTok, methods: ["totp", "recovery"], organization: u.organization });
    }
    if (a === "/auth/mfa/totp") {
      if (j.code !== "123456") return send(res, 401, { detail: "Invalid code." });
      const hdr = req.headers.authorization || "";
      const bearer = hdr.startsWith("Bearer ") ? hdr.slice(7) : (j.mfa_token || "");
      const u = mfaTokens[bearer] || rootUser;
      const tok = u.username === "owner" ? "tok-owner" : "tok-root";
      currentTokenUser = u;
      return send(res, 200, { access_token: tok, token_type: "bearer", must_change_password: false, user: u, organization: u.organization });
    }
    if (a === "/auth/me") return send(res, 200, activeUser);
    if (a === "/auth/refresh" && req.method === "POST") {
      const tok = activeUser?.username === "owner" ? "owner-token" : "analyst-token";
      return send(res, 200, { access_token: tok, token_type: "bearer", expires_in_minutes: 10080 });
    }

    if (a === "/dashboard") {
      const openF = findings.filter((f) => f.status === "open");
      const solvedF = findings.filter((f) => f.status === "solved");
      return send(res, 200, {
        security_score: 76,
        running_scans: scans.filter((s) => ["running", "queued"].includes(s.status)).length,
        active_agents: 1,
        open_findings: openF.length,
        critical_high: openF.filter((f) => ["critical", "high"].includes(f.severity)).length,
        distribution: { critical: 1, high: 2, medium: 2, low: 0, info: 0 },
        score_history: hist,
        recent_scans: scans.slice(0, 6).map((s) => ({
          ...s,
          mode: s.mode || "standard",
          estimated_seconds: s.estimated_seconds || (s.kind === "web" ? 120 : 60),
          elapsed_seconds: s.status === "success" ? 142 : null,
        })),
        alerts,
        has_scans: true,
        findings_by_status: { open: openF.length, solved: solvedF.length, accepted: 0, false_positive: 0 },
        remediation_rate: findings.length ? Math.round((solvedF.length * 100) / findings.length) : 0,
        scan_stats: {
          total: scans.length,
          success: scans.filter((s) => s.status === "success").length,
          failed: scans.filter((s) => s.status === "failed").length,
          running: scans.filter((s) => ["running", "queued"].includes(s.status)).length,
          awaiting_approval: 0,
          web: scans.filter((s) => s.kind === "web").length,
          network: scans.filter((s) => s.kind === "network").length,
          avg_duration_seconds: 142,
        },
        assets_summary: {
          total_assets: nodes.length,
          authorized_targets: targets.filter((t) => t.status === "approved").length,
          web_targets: targets.filter((t) => t.status === "approved" && t.kind === "web").length,
          network_targets: targets.filter((t) => t.status === "approved" && t.kind === "network").length,
        },
        top_risky_assets: [
          { asset: "192.168.1.1", target_id: "t1", open_count: 2, critical: 1, high: 1, medium: 0, low: 0, info: 0 },
          { asset: "192.168.1.20", target_id: "t1", open_count: 2, critical: 0, high: 0, medium: 2, low: 0, info: 0 },
          { asset: "192.168.1.30", target_id: "t1", open_count: 1, critical: 0, high: 1, medium: 0, low: 0, info: 0 },
        ],
        recent_findings: openF.slice(0, 6).map((f) => ({
          id: f.id,
          title: f.title,
          severity: f.severity,
          asset: f.port ? `${f.asset}:${f.port}` : f.asset,
          tool: f.tool,
          cve: f.cve,
          first_seen: f.first_seen,
          last_scan_id: f.last_scan_id,
        })),
        tool_coverage: [
          { tool: "nmap", count: 4 },
          { tool: "http", count: 1 },
        ],
        scan_volume: Array.from({ length: 14 }, (_, i) => {
          const d = new Date(now - (13 - i) * 864e5).toISOString().slice(0, 10);
          return { date: d, scans: i === 13 ? 2 : i === 10 ? 1 : 0, findings: i === 13 ? 6 : i === 10 ? 3 : 0 };
        }),
      });
    }
    if (a.startsWith("/alerts")) return send(res, 200, alerts);

    if (m === "GET" && a === "/scans/compare") {
      return send(res, 200, {
        security_score_improvement: 12,
        resolved_vulnerabilities: [{ id: "r1", title: "Weak TLS Cipher Suite", severity: "medium" }],
        new_vulnerabilities: [{ id: "n1", title: "Missing CSP Header", severity: "low" }],
        persistent_vulnerabilities: [{ id: "f1", title: "Exposed File/Directory: /.env", severity: "critical" }],
      });
    }
    if (m === "GET" && a === "/scans") {
      const activeCount = scans.filter((s) => s.status === "running" || s.status === "queued").length;
      return send(res, 200, { total: scans.length, active_count: activeCount, max_concurrent_scans: 3, items: scans });
    }
    if (m === "GET" && /^\/scans\/[^/]+\/findings$/.test(a)) return send(res, 200, findings);
    if (m === "GET" && /^\/scans\/[^/]+$/.test(a)) {
      const s = scans.find((x) => x.id === a.split("/")[2]);
      return s ? send(res, 200, s) : send(res, 404, { detail: "Scan not found." });
    }

    if (m === "POST" && a === "/targets/check-scope") {
      const ok = String(j.value).startsWith("192.168.1") || String(j.value).includes("example.com");
      return send(res, 200, ok
        ? { allowed: true, reason: "Authorized.", target_id: "t1", normalized: j.value, scope_class: "private" }
        : { allowed: false, reason: "This target is not registered. Add it under Targets and confirm authorization.", target_id: null, normalized: j.value + (j.kind === "network" && !String(j.value).includes("/") ? "/32" : ""), scope_class: "private" });
    }
    if (m === "POST" && a === "/scans") {
      const activeNow = scans.filter((s) => s.status === "running" || s.status === "queued").length;
      if (activeNow >= 3) {
        return send(res, 429, { detail: "Maximum 3 concurrent scans can run at once (3/3 active)." });
      }
      if (j.kind === "web" && j.requires_auth) {
        if (!String(j.auth_username || "").trim() || !j.auth_password) {
          return send(res, 422, { detail: "Target authentication requires both username/email and password." });
        }
      }
      const mode = j.mode === "advanced" ? "advanced" : "standard";
      const mins = (j.kind === "web" && mode === "advanced") ? Math.max(7, Math.min(30, Number(j.duration_minutes || 7))) : null;
      const creditsCost = j.kind === "network" ? platformSettings.network_scan_credits : mode === "advanced" ? (platformSettings.advanced_base_credits + mins * platformSettings.advanced_credits_per_min) : platformSettings.standard_scan_credits;
      const estSecs = j.kind === "network" ? 90 : mode === "advanced" ? mins * 60 : 240;
      const s = {
        id: "s9",
        kind: j.kind,
        mode,
        duration_minutes: mins,
        credits_cost: creditsCost,
        target: j.value,
        name: j.name || "",
        status: "awaiting_approval",
        progress: 0,
        current_step: "",
        plan: {
          ...planTemplate(j.kind),
          options: {
            top_ports: 200,
            mode,
            duration_minutes: mins,
            credits_cost: creditsCost,
            estimated_seconds: estSecs,
            ...(j.kind === "web" && j.requires_auth ? { requires_auth: true } : {}),
          },
        },
        created_by: activeUser.username,
        approved_by: "",
        created_at: new Date().toISOString(),
        started_at: null,
        finished_at: null,
        estimated_seconds: estSecs,
        elapsed_seconds: null,
        eta_seconds: null,
        error: "",
        score: null,
        risk_score: null,
        host_count: 0,
        finding_counts: {},
        target_id: "t1",
      };
      scans = [s, ...scans.filter((x) => x.id !== "s9")];
      return send(res, 201, s);
    }
    if (m === "POST" && /^\/scans\/[^/]+\/approve$/.test(a)) {
      const s = scans.find((x) => x.id === a.split("/")[2]);
      s.status = "queued";
      s.current_step = "Queued";
      return send(res, 200, s);
    }
    if (m === "POST" && /^\/scans\/[^/]+\/cancel$/.test(a)) {
      const s = scans.find((x) => x.id === a.split("/")[2]);
      s.status = "cancelled";
      return send(res, 200, s);
    }
    if (m === "DELETE" && /^\/scans\/[^/]+$/.test(a)) {
      const sid = a.split("/")[2];
      const s = scans.find((x) => x.id === sid);
      if (!s) return send(res, 404, { detail: "Scan not found." });
      if (s.status === "running" || s.status === "queued") {
        return send(res, 409, { detail: "Cancel the active scan before deleting it." });
      }
      scans = scans.filter((x) => x.id !== sid);
      return send(res, 200, { deleted: true, scan_id: sid, report_deleted: true });
    }

    if (m === "POST" && a === "/targets") {
      const t = { ...targets[1], id: "t9", value: j.value, status: "pending" };
      return send(res, 201, t);
    }
    if (a === "/targets") return send(res, 200, targets);
    if (a === "/assets") {
      return send(res, 200, nodes.map((n) => ({
        id: n.id,
        ip: n.ip,
        hostname: n.label === n.ip ? "" : n.label,
        device_type: n.type,
        os: n.os,
        vendor: n.vendor,
        mac: "",
        open_ports: n.ports.map((portNum) => ({ port: portNum })),
        first_seen: iso(3e6),
        last_seen: iso(2.8e6),
        target_id: "t1",
      })));
    }

    if (m === "GET" && a === "/findings") {
      let r = findings;
      const sev = url.searchParams.get("severity");
      const st = url.searchParams.get("status");
      const q = url.searchParams.get("q");
      if (sev) r = r.filter((f) => f.severity === sev);
      if (st) r = r.filter((f) => f.status === st);
      if (q) r = r.filter((f) => (f.title + f.asset).toLowerCase().includes(q.toLowerCase()));
      return send(res, 200, r);
    }
    if (m === "GET" && a === "/findings/nvd/lookup") {
      const cveId = (url.searchParams.get("cve_id") || url.searchParams.get("q") || "CVE-2021-44228").toUpperCase();
      const item = {
        cve_id: cveId.startsWith("CVE-") ? cveId : "CVE-2021-44228",
        source: "NIST NVD v2.0",
        nvd_url: "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        cvss_score: 10.0,
        cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        cvss_version: "3.1",
        severity: "critical",
        description: "Apache Log4j2 JNDI lookup remote code execution vulnerability.",
        cwe_ids: ["CWE-502"],
        kev_listed: true,
        epss_score: 97.6,
        epss_percentile: 99.9,
        references: [{ url: "https://logging.apache.org/log4j/2.x/security.html", source: "Apache", tags: ["Vendor Advisory"] }],
      };
      return send(res, 200, { query: cveId, found: true, item, items: [item] });
    }
    if (m === "GET" && /^\/findings\/[^/]+\/screenshots$/.test(a)) {
      const fid = a.split("/")[2];
      const svgShot = (label, color) =>
        "data:image/svg+xml;base64," +
        Buffer.from(
          `<svg xmlns="http://www.w3.org/2000/svg" width="640" height="360"><rect width="640" height="360" fill="#0B1120"/><text x="28" y="60" fill="${color}" font-family="monospace" font-size="18">${label} (${fid})</text></svg>`
        ).toString("base64");
      return send(res, 200, {
        finding_id: fid,
        screenshots: [
          { id: "shot-1", title: "1. Live Target Browser View", caption: "Live target endpoint capture", data_url: svgShot("Live Target Capture", "#5FA8FF") },
          { id: "shot-2", title: "2. Full HTTP Request & Payload Injection", caption: "Exact raw HTTP request", data_url: svgShot("HTTP Request Trace", "#F97316") },
          { id: "shot-3", title: "3. Server Response & Verification Proof", caption: "Verified response proof", data_url: svgShot("Response Confirmation", "#3DD68C") },
        ],
      });
    }
    if (m === "GET" && /^\/findings\/[^/]+$/.test(a)) {
      const f = findings.find((x) => x.id === a.split("/")[2]);
      return f
        ? send(res, 200, { ...f, seen_in: [{ scan_id: "s1", target: "192.168.1.0/24", finished_at: iso(2.8e6) }] })
        : send(res, 404, { detail: "Finding not found." });
    }
    if (m === "PATCH" && /^\/findings\/[^/]+$/.test(a)) {
      const f = findings.find((x) => x.id === a.split("/")[2]);
      if (["accepted", "false_positive"].includes(j.status) && (j.note || "").length < 5) {
        return send(res, 422, { detail: "Add a short note explaining why (at least 5 characters)." });
      }
      f.status = j.status;
      f.status_note = j.note;
      return send(res, 200, f);
    }

    if (a === "/network-map") {
      return send(res, 200, [{ scan_id: "s1", target: "192.168.1.0/24", name: "Office LAN", finished_at: iso(2.8e6), host_count: 6, finding_counts: counts, score: 76 }]);
    }
    if (a === "/network-map/s1") {
      return send(res, 200, {
        cidr: "192.168.1.0/24",
        nodes,
        edges: nodes.slice(1).map((n) => ({ from: "192.168.1.1", to: n.id })),
        counts: {},
        inferred: true,
        scan: { id: "s1", target: "192.168.1.0/24", name: "Office LAN", finished_at: iso(2.8e6), score: 76 },
      });
    }

    if (m === "GET" && a === "/knowledgebase") {
      const sev = url.searchParams.get("severity");
      const q = (url.searchParams.get("search") || "").toLowerCase();
      let list = kbArticles;
      if (sev) list = list.filter((x) => x.severity === sev);
      if (q) list = list.filter((x) => (x.title + x.cwe_id + x.description).toLowerCase().includes(q));
      return send(res, 200, list.map(({ vulnerable_code, remediation_code, ...rest }) => rest));
    }
    if (m === "GET" && /^\/knowledgebase\/[^/]+$/.test(a)) {
      const id = decodeURIComponent(a.split("/")[2]);
      const art = kbArticles.find((x) => x.id === id);
      return art ? send(res, 200, art) : send(res, 404, { detail: "Article not found." });
    }

    if (m === "POST" && a === "/threats/breach-check") {
      return send(res, 200, {
        email: j.email,
        risk_score: 78,
        risk_label: "High Exposure",
        plaintext_passwords: 1,
        breach_count: 1,
        exposed_data_types: ["Email addresses", "Passwords", "IP addresses"],
        paste_count: 2,
        ai_analysis: {
          threat_level: "High",
          verdict: "Exposed credentials detected in public breach archives",
          summary: "Rotate account credentials and enforce multi-factor authentication.",
          primary_threat_vector: "Credential stuffing",
          remediation_checklist: ["Rotate exposed password immediately", "Enforce phishing-resistant MFA"],
        },
        breaches: [
          {
            name: "Collection Archive",
            domain: "archive.example",
            date: "2024-03-12",
            details: "Public credential dump indexed from third-party incident.",
            data_classes: ["Email addresses", "Passwords"],
          },
        ],
      });
    }

    if (m === "POST" && a === "/ai/chat") {
      return send(res, 200, {
        answer: "Prioritize remediating the Exposed /.env file first so secrets cannot be harvested.",
        key_points: ["Deny dotfile routes in Nginx", "Rotate exposed tokens"],
        suggestions: ["Show Nginx dotfile deny rule"],
        references: ["CWE-552"],
      });
    }

    if (a === "/platform/public-policy") {
      return send(res, 200, {
        allow_public_registration: platformSettings.allow_public_registration,
        maintenance_mode: platformSettings.maintenance_mode,
      });
    }
    if (m === "GET" && a === "/platform/settings") {
      return send(res, 200, { is_super_admin: !!activeUser.is_super_admin, ...platformSettings });
    }
    if (m === "PUT" && a === "/platform/settings") {
      platformSettings = { ...platformSettings, ...j };
      mockAuditLogs = [
        { id: "al" + (mockAuditLogs.length + 1), action: "platform.settings_updated", detail: "Updated control plane settings", ip: "127.0.0.1", username: activeUser.username, organization: activeUser.organization, created_at: new Date().toISOString() },
        ...mockAuditLogs,
      ];
      return send(res, 200, { status: "ok", settings: platformSettings });
    }
    if (m === "POST" && a === "/platform/settings/test-email") {
      return send(res, 200, { ok: true, message: "Test email queued." });
    }
    if (m === "POST" && a === "/platform/settings/test-webhook") {
      return send(res, 200, { ok: true, status_code: 200, message: "Webhook responded with HTTP 200." });
    }
    if (m === "GET" && a === "/platform/audit-logs") {
      return send(res, 200, mockAuditLogs);
    }
    if (a === "/platform/plans") return send(res, 200, plans);
    if (a === "/platform/my-subscription") {
      const pl = plans.find((x) => x.id === activeUser.plan) || plans[0];
      const used = 15;
      const limit = pl.credits_limit ?? pl.scan_limit ?? 100;
      return send(res, 200, {
        is_super_admin: !!activeUser.is_super_admin,
        plan_id: pl.id,
        plan_name: pl.name,
        price_monthly: pl.price_monthly,
        credits_limit: limit,
        base_credits_limit: limit,
        bonus_credits: 0,
        credits_used: used,
        credits_remaining: limit >= 999999 ? 999999 : Math.max(0, limit - used),
        pricing: {
          network_scan_credits: platformSettings.network_scan_credits,
          standard_scan_credits: platformSettings.standard_scan_credits,
          advanced_base_credits: platformSettings.advanced_base_credits,
          advanced_credits_per_min: platformSettings.advanced_credits_per_min,
          min_advanced_minutes: platformSettings.min_advanced_minutes,
          max_advanced_minutes: platformSettings.max_advanced_minutes,
        },
        scans_used: 2,
        scan_limit: limit,
        scans_remaining: limit >= 999999 ? 999999 : Math.max(0, limit - used),
        bonus_scans: 0,
        features: pl.features,
      });
    }
    if (a === "/platform/stats") {
      return send(res, 200, {
        total_members: members.length,
        active_members: members.filter((x) => x.is_active).length,
        total_scans: scans.length,
        credits_consumed_month: 155,
        estimated_mrr: 448,
        plans_breakdown: Object.fromEntries(plans.map((pl) => [pl.id, { name: pl.name, count: members.filter((m) => m.plan_id === pl.id).length, price: pl.price_monthly, credits_limit: pl.credits_limit }])),
      });
    }
    if (m === "GET" && a === "/platform/members") return send(res, 200, members);
    if (m === "POST" && /^\/platform\/members\/[^/]+\/bonus-(credits|scans)$/.test(a)) {
      const uid = a.split("/")[3];
      const mem = members.find((x) => x.id === uid);
      const amt = Number(j.amount || 0);
      if (mem) {
        mem.bonus_credits = (mem.bonus_credits || 0) + amt;
        mem.bonus_scans = mem.bonus_credits;
        mem.credits_limit = (mem.credits_limit || 100) + amt;
        mem.credits_remaining = (mem.credits_remaining || 0) + amt;
        mem.scans_remaining = mem.credits_remaining;
      }
      return send(res, 200, { message: `Granted +${amt} bonus credits.` });
    }
    if (m === "POST" && /^\/platform\/members\/[^/]+\/plan$/.test(a)) {
      const uid = a.split("/")[3];
      const mem = members.find((x) => x.id === uid);
      const pl = plans.find((x) => x.id === j.plan_id);
      if (mem && pl) {
        mem.plan_id = pl.id;
        mem.plan_name = pl.name;
        mem.scan_limit = pl.scan_limit;
      }
      return send(res, 200, { message: `Updated plan to ${pl?.name || j.plan_id}.` });
    }
    if (m === "POST" && /^\/platform\/members\/[^/]+\/status$/.test(a)) {
      const uid = a.split("/")[3];
      const mem = members.find((x) => x.id === uid);
      if (mem) mem.is_active = !!j.is_active;
      return send(res, 200, { message: "Updated member status." });
    }
    if (m === "DELETE" && /^\/platform\/members\/[^/]+$/.test(a)) {
      const uid = a.split("/")[3];
      members = members.filter((x) => x.id !== uid);
      return send(res, 200, { message: "Member deleted." });
    }
    if (m === "PUT" && /^\/platform\/plans\/[^/]+$/.test(a)) {
      const pid = a.split("/")[3];
      plans = plans.map((x) => (x.id === pid ? { ...x, ...j } : x));
      return send(res, 200, { message: "Plan updated." });
    }

    if (a === "/users") {
      return send(res, 200, [
        rootUser,
        { ...rootUser, id: "u2", username: "alice", email: "alice@acme.com", role: "analyst", last_login: null },
        { ...rootUser, id: "u3", username: "victor", email: "victor@acme.com", role: "viewer", must_change_password: true },
      ]);
    }
    if (a === "/mfa/status") return send(res, 200, { totp: true, webauthn: [], recovery_codes_left: 8 });
    if (a === "/settings/ai") return send(res, 200, { provider: "openrouter", model: "deepseek/deepseek-v4.1-flash", configured: true });

    return send(res, 404, { detail: "mock: not found " + a });
  });
});

const PORT = Number(process.env.MOCK_PORT || 8099);
if (require.main === module) server.listen(PORT, () => console.log("mock API + UI on " + PORT));
module.exports = { server, PORT };
