import { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "../api.js";
import { ScoreRing } from "../charts.jsx";
import { useApp } from "../context.jsx";
import { Icon } from "../icons.jsx";
import { ErrorBox, Floating, Progress, SevPill, Spinner, StatusPill } from "../ui.jsx";
import { ago, errMsg, fmtDate } from "../util.js";
import { CopyButton, CvssPill } from "./shared.jsx";

function stripMd(text) {
  return String(text || "")
    .replace(/\*\*(.*?)\*\*/g, "$1")
    .replace(/`([^`]*)`/g, "$1")
    .trim();
}

/**
 * Parses backend structured Markdown descriptions (ghost_analyst / deep_hunter)
 * and raw evidence text into clean fields with zero leaked markdown syntax.
 */
function parseStructuredFinding(rawDesc, rawEvidence) {
  const sections = [];
  const lines = String(rawDesc || "").split(/\r?\n/);
  let currentHeading = "";
  let buffer = [];

  for (const line of lines) {
    const hMatch = line.match(/^#{2,4}\s+(.+)$/);
    if (hMatch) {
      if (currentHeading || buffer.length) {
        sections.push({ heading: stripMd(currentHeading), body: buffer.join("\n").trim() });
      }
      currentHeading = hMatch[1].replace(/[^\x20-\x7E]/g, "").trim();
      buffer = [];
    } else {
      buffer.push(line);
    }
  }
  if (currentHeading || buffer.length) {
    sections.push({ heading: stripMd(currentHeading), body: buffer.join("\n").trim() });
  }

  const kvList = [];
  const mechanicsParas = [];
  let targetUrl = "";
  let endpointPath = "";
  let component = "";
  let protocolPort = "";
  let httpMethod = "";
  let payloadTested = "";
  let verificationVec = "";
  let vectorString = "";
  let parsedScore = null;
  let parsedCwe = "";
  let impactText = "";

  const parseKvLines = (block) => {
    const pairs = [];
    for (const ln of String(block || "").split(/\r?\n/)) {
      const m = ln.match(/^\s*[-*]\s+\*\*([^*]+)\*\*\s*:\s*(.+)$/);
      if (m) {
        pairs.push({ key: stripMd(m[1]), val: stripMd(m[2]) });
      }
    }
    return pairs;
  };

  for (const sec of sections) {
    const hLow = sec.heading.toLowerCase();
    const kvs = parseKvLines(sec.body);

    if (hLow.includes("location")) {
      for (const { key, val } of kvs) {
        const kLow = key.toLowerCase();
        if (kLow.includes("full target url") || (kLow.includes("target url") && val.startsWith("http"))) {
          targetUrl = val;
        } else if (kLow.includes("endpoint") || kLow.includes("target url")) {
          if (val.startsWith("http")) targetUrl = val;
          else endpointPath = val;
        } else if (kLow.includes("component") || kLow.includes("parameter")) {
          component = val;
        } else if (kLow.includes("method") || kLow.includes("protocol") || kLow.includes("service")) {
          protocolPort = val;
          if (/\bPOST\b/i.test(val)) httpMethod = "POST";
          else if (/\bPUT\b/i.test(val)) httpMethod = "PUT";
        }
        kvList.push({ key, val });
      }
    } else if (hLow.includes("exploitation") || hLow.includes("proof") || hLow.includes("payload")) {
      for (const { key, val } of kvs) {
        const kLow = key.toLowerCase();
        if (kLow.includes("payload") || kLow.includes("indicator")) payloadTested = val;
        else if (kLow.includes("verification")) verificationVec = val;
        else if (kLow.includes("vector") && val.startsWith("CVSS:")) vectorString = val;
      }
    } else if (hLow.includes("severity") || hLow.includes("scoring")) {
      for (const { key, val } of kvs) {
        const kLow = key.toLowerCase();
        if (kLow.includes("score")) {
          const numM = val.match(/(\d+(?:\.\d+)?)/);
          if (numM) parsedScore = parseFloat(numM[1]);
        } else if (kLow.includes("taxonomy") || kLow.includes("classification")) {
          const cweM = val.match(/(CWE-\d+|CVE-\d+-\d+)/i);
          if (cweM) parsedCwe = cweM[1].toUpperCase();
        } else if (kLow.includes("impact")) {
          impactText = val;
        }
      }
    } else if (hLow.includes("mechanics") || hLow.includes("technical analysis") || sec.heading === "") {
      const cleanedBody = sec.body
        .split(/\r?\n/)
        .filter((l) => !/^\s*[-*]\s+\*\*[^*]+\*\*\s*:/.test(l))
        .map(stripMd)
        .filter(Boolean)
        .join("\n");
      if (cleanedBody) mechanicsParas.push(cleanedBody);
    }
  }

  const evKvs = parseKvLines(rawEvidence);
  for (const { key, val } of evKvs) {
    const kLow = key.toLowerCase();
    if (!payloadTested && (kLow.includes("payload") || kLow.includes("indicator"))) payloadTested = val;
    if (!verificationVec && kLow.includes("verification")) verificationVec = val;
    if (!vectorString && val.startsWith("CVSS:")) vectorString = val;
  }

  const mechJoined = mechanicsParas.join("\n\n");
  const urlInMech = mechJoined.match(/https?:\/\/[^\s"'<>),]+/i);
  const fullDiscoveredUrl = urlInMech ? urlInMech[0].replace(/\.$/, "") : targetUrl;
  let derivedPath = endpointPath;
  if ((!derivedPath || derivedPath === "/") && fullDiscoveredUrl) {
    try {
      const u = new URL(fullDiscoveredUrl);
      derivedPath = (u.pathname || "/") + (u.search || "");
    } catch {
      derivedPath = "/";
    }
  }

  if (!httpMethod) {
    if (/\bPOST\b|json .*payload|\{"email":|\{"username":|xml doctype/i.test(`${mechJoined} ${payloadTested}`)) {
      httpMethod = "POST";
    } else {
      httpMethod = "GET";
    }
  }

  const cleanEvidenceText =
    evKvs.length > 0
      ? evKvs.map(({ key, val }) => `${key}: ${val}`).join("\n")
      : stripMd(rawEvidence);

  return {
    locationFields: kvList,
    mechanicsText: mechJoined,
    targetUrl: fullDiscoveredUrl,
    endpointPath: derivedPath || "/",
    component,
    protocolPort,
    httpMethod,
    payloadTested,
    verificationVec,
    vectorString,
    parsedScore,
    parsedCwe,
    impactText,
    cleanEvidenceText,
  };
}

const CVSS_METRIC_DESCRIPTIONS = {
  AV: {
    N: ["Attack Vector (AV)", "Network (AV:N)", "Exploitable remotely over the network without requiring local shell or physical access."],
    A: ["Attack Vector (AV)", "Adjacent (AV:A)", "Requires attacker presence on the same local or adjacent network segment."],
    L: ["Attack Vector (AV)", "Local (AV:L)", "Requires local shell or user session execution access."],
  },
  AC: {
    L: ["Attack Complexity (AC)", "Low (AC:L)", "No specialized timing or rare race conditions required; trigger succeeds reliably."],
    H: ["Attack Complexity (AC)", "High (AC:H)", "Requires specific environmental conditions outside attacker control."],
  },
  PR: {
    N: ["Privileges Required (PR)", "None (PR:N)", "No authenticated account, session cookie, or authorization token required."],
    L: ["Privileges Required (PR)", "Low (PR:L)", "Requires standard authenticated user privileges."],
    H: ["Privileges Required (PR)", "High (PR:H)", "Requires administrative or elevated privileged role."],
  },
  UI: {
    N: ["User Interaction (UI)", "None (UI:N)", "Vulnerability can be triggered autonomously without victim interaction."],
    R: ["User Interaction (UI)", "Required (UI:R)", "Requires a victim or operator to click or visit a crafted endpoint."],
  },
  S: {
    U: ["Scope (S)", "Unchanged (S:U)", "Exploit impact remains bounded within the vulnerable application component."],
    C: ["Scope (S)", "Changed (S:C)", "Exploitation compromises resources beyond the vulnerable component boundary."],
  },
  C: {
    H: ["Confidentiality (C)", "High (C:H)", "Direct exposure of database contents, credentials, configuration files, or user secrets."],
    L: ["Confidentiality (C)", "Low (C:L)", "Partial metadata or limited non-privileged information disclosure."],
    N: ["Confidentiality (C)", "None (C:N)", "No direct confidentiality breach measured."],
  },
  I: {
    H: ["Integrity (I)", "High (I:H)", "Unauthorized modification of backend state, stored data, or system files is possible."],
    L: ["Integrity (I)", "Low (I:L)", "Limited response or header tampering capability."],
    N: ["Integrity (I)", "None (I:N)", "No integrity modification observed."],
  },
  A: {
    H: ["Availability (A)", "High (A:H)", "Complete disruption or exhaustion of target application services."],
    L: ["Availability (A)", "Low (A:L)", "Reduced responsiveness or intermittent service throttling."],
    N: ["Availability (A)", "None (A:N)", "Target service uptime remains unaffected."],
  },
};

function decodeCvssMetrics(vectorStr) {
  const parts = String(vectorStr || "").replace(/^CVSS:3\.\d\//, "").split("/");
  const out = [];
  for (const part of parts) {
    const [k, v] = part.split(":");
    const entry = CVSS_METRIC_DESCRIPTIONS[k]?.[v];
    if (entry) out.push({ code: k, valCode: v, name: entry[0], val: entry[1], desc: entry[2] });
  }
  return out;
}

function classifyFindingProfile(f, parsed, endpointPath) {
  const tLower = (f.title || "").toLowerCase();
  const isNullByte = tLower.includes("null byte");
  const isDirListing = tLower.includes("directory listing");
  const isFileDump =
    !isNullByte &&
    (tLower.includes(".sql") ||
      tLower.includes("dump") ||
      tLower.includes(".env") ||
      tLower.includes("backup") ||
      tLower.includes("exposed ") ||
      tLower.includes(".git") ||
      tLower.includes(".kdbx") ||
      tLower.includes(".key") ||
      tLower.includes("robots.txt") ||
      tLower.includes("security.txt") ||
      /\.(sql|env|bak|kdbx|key|pub|md|yml)$/i.test(endpointPath));
  const isJwt = tLower.includes("jwt");
  const isIdor = tLower.includes("idor") || tLower.includes("direct object") || tLower.includes("access control");
  const isCors = tLower.includes("cors");
  const isHeader = tLower.includes("security header");
  const isRedirect = tLower.includes("redirect");
  const isStack = tLower.includes("stack trace") || tLower.includes("path disclosure");
  const isRateLimit = tLower.includes("rate limit") || tLower.includes("brute-force");
  const isXxe = tLower.includes("xxe") || tLower.includes("xml external");
  const isVulnComp = tLower.includes("outdated") || tLower.includes("vulnerable client-side");
  const isXss = tLower.includes("xss") || tLower.includes("cross-site scripting");
  const isSqli = !isFileDump && (tLower.includes("sql injection") || tLower.includes("sqli"));
  const isDiagnostic = tLower.includes("trace") || tLower.includes("elmah") || tLower.includes("actuator") || tLower.includes("metrics");

  if (isSqli) {
    return {
      cweId: f.cve || parsed.parsedCwe || "CWE-89",
      cweName: "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
      cweSummary: "User-controlled data is concatenated directly into backend SQL statements without parameterized placeholders, altering query structure and execution logic.",
      owaspCat: "A03:2021 - Injection",
      asvsRef: "ASVS V5.3.4 (Parameterized Queries)",
      mitreTtp: { id: "T1190", name: "Exploit Public-Facing Application (SQLi)", tactic: "Initial Access & Exfiltration" },
      attackScenario: [
        "Attacker identifies unsanitized input vector (JSON auth body or query string parameter).",
        "Crafts boolean tautology or syntax-breaking SQL payload to force unintended query branches.",
        "Extracts database records, password hashes, or mints administrative authentication tokens.",
      ],
      vulnSnippet: `// Vulnerable string interpolation inside SQL query\nconst query = \`SELECT * FROM Users WHERE email = '\${req.body.email}' AND deletedAt IS NULL\`;\nconst [user] = await sequelize.query(query);`,
      safeSnippet: `// Secure parameterized ORM / Prepared Statement binding\nconst user = await models.User.findOne({\n  where: { email: String(req.body.email || "").trim() },\n});`,
      configPatch: `# Enforce strict JSON schema validation before database calls:\n# ajv.compile({ type: "object", properties: { email: { type: "string", format: "email" } }, required: ["email"] })`,
      contextGuidance: "Untrusted input alters backend SQL query syntax directly, allowing unauthenticated administrative login bypass, schema enumeration, and full database record extraction.",
      regressionTest: "Verify that submitting `' OR 1=1--` or `')) OR 1=1--` returns HTTP 401/400 with empty records and zero SQL error messages.",
    };
  }
  if (isJwt) {
    return {
      cweId: f.cve || parsed.parsedCwe || "CWE-347",
      cweName: "Improper Verification of Cryptographic Signature & JWT Claims Exposure",
      cweSummary: "JSON Web Tokens are accepted without strict algorithm allowlisting, omit expiration (`exp`) lifetimes, or embed sensitive credentials inside base64url claims.",
      owaspCat: "A07:2021 - Identification and Authentication Failures",
      asvsRef: "ASVS V3.5.3 (Asymmetric JWT Validation)",
      mitreTtp: { id: "T1528", name: "Steal Application Access Token / Forgery", tactic: "Credential Access" },
      attackScenario: [
        "Attacker obtains or inspects an issued JWT bearer token.",
        "Decodes base64url claims to harvest sensitive hashes/secrets or rewrites header to `alg: none`.",
        "Replays forged/indefinite token against protected API endpoints to impersonate privileged users.",
      ],
      vulnSnippet: `// Vulnerable JWT verification without algorithm allowlist & excessive claims\nconst payload = jwt.decode(token); // Does not enforce signature!\nconst signed = jwt.sign({ ...user.toJSON() }, privateKey); // Leaks password/totpSecret`,
      safeSnippet: `// Strict signature + algorithm verification and minimal claims\nconst payload = jwt.verify(token, publicKey, {\n  algorithms: ["RS256"],\n  issuer: "orion-auth",\n});\nconst safeToken = jwt.sign({ sub: user.id, role: user.role }, privateKey, { algorithm: "RS256", expiresIn: "15m" });`,
      configPatch: `# Reject unsigned tokens & tokens lacking short-lived 'exp' claims at the API gateway.`,
      contextGuidance: "Weak JWT validation allows attackers to forge unsigned `alg: none` tokens, replay non-expiring sessions indefinitely, or extract sensitive credential fields directly from decoded JWT claims.",
      regressionTest: "Send `Authorization: Bearer <alg:none forged token>` and assert all protected API routes respond HTTP 401 Unauthorized.",
    };
  }
  if (isIdor) {
    return {
      cweId: f.cve || parsed.parsedCwe || "CWE-639",
      cweName: "Authorization Bypass Through User-Controlled Key (IDOR / BOLA)",
      cweSummary: "API handlers resolve database records directly from client-supplied numeric IDs or path keys without asserting ownership against the authenticated session.",
      owaspCat: "A01:2021 - Broken Access Control",
      asvsRef: "ASVS V4.2.1 (Object-Level Access Control)",
      mitreTtp: { id: "T1530", name: "Data from Cloud / API Object Repository", tactic: "Collection" },
      attackScenario: [
        "Attacker observes sequential object route (`/api/Users/1`, `/rest/basket/1`, `/api/Feedbacks`).",
        "Iterates IDs (`/2`, `/3`, ...) or queries collection endpoints without an elevated session.",
        "Harvests private customer PII, orders, payment metadata, and internal records across tenants.",
      ],
      vulnSnippet: `// Vulnerable object lookup without ownership verification\napp.get("/rest/basket/:id", authenticate, async (req, res) => {\n  const basket = await BasketModel.findByPk(req.params.id);\n  return res.json(basket);\n});`,
      safeSnippet: `// Enforced tenant / subject ownership verification\napp.get("/rest/basket/:id", authenticate, async (req, res) => {\n  const basket = await BasketModel.findOne({ where: { id: req.params.id, UserId: req.user.id } });\n  if (!basket) return res.status(403).json({ error: "Forbidden" });\n  return res.json(basket);\n});`,
      configPatch: `# Replace sequential integer keys with UUIDv4 identifiers and apply centralized RBAC middleware on every /api/* route.`,
      contextGuidance: "Missing object-level authorization permits horizontal/vertical enumeration of arbitrary customer records, baskets, and user profiles via predictable identifiers.",
      regressionTest: "Authenticate as User A and request User B's resource ID; verify response is HTTP 403 Forbidden.",
    };
  }
  if (isNullByte) {
    return {
      cweId: f.cve || parsed.parsedCwe || "CWE-158",
      cweName: "Improper Neutralization of Null Byte or NUL Character Extension Bypass",
      cweSummary: "File download validation checks trailing extension before URL-decoding or C-string truncation strips `%00`/`%2500` null bytes, bypassing extension allowlists.",
      owaspCat: "A03:2021 - Injection",
      asvsRef: "ASVS V12.3.1 (Path Canonicalization)",
      mitreTtp: { id: "T1190", name: "Exploit Public-Facing Application (Null-Byte Bypass)", tactic: "Initial Access" },
      attackScenario: [
        "Server rejects direct download of `.bak` or `.key` files with HTTP 403 Forbidden.",
        "Attacker appends URL-encoded null byte (`%2500.md`) so allowlist sees `.md` while FS reads `.bak`.",
        "Restricted backup archives, source manifests, and internal keys are downloaded publicly.",
      ],
      vulnSnippet: `// Vulnerable extension check prior to decoding/canonicalization\nif (!file.endsWith(".md") && !file.endsWith(".pdf")) return res.status(403).end();\nres.sendFile(path.resolve("ftp/", decodeURIComponent(file))); // %00 truncates path!`,
      safeSnippet: `// Reject null bytes and validate canonical path against strict filename allowlist\nif (file.includes("\\0") || /%00|%2500/i.test(file)) return res.status(400).end();\nconst safeName = path.basename(decodeURIComponent(file));\nconst allowedExt = [".md", ".pdf"].includes(path.extname(safeName));`,
      configPatch: `# Deny encoded null bytes at Nginx/WAF layer:\nif ($request_uri ~* "%00") { return 400; }`,
      contextGuidance: "Double-encoded null bytes (`%2500.md`) fool extension allowlists into permitting arbitrary restricted backups and non-whitelisted files.",
      regressionTest: "Request `<restricted_file>%2500.md` and confirm server returns HTTP 400 or 403.",
    };
  }
  if (isXss) {
    return {
      cweId: f.cve || parsed.parsedCwe || "CWE-79",
      cweName: "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
      cweSummary: "Untrusted input is reflected unescaped or passed through dangerous DOM sinks (`bypassSecurityTrustHtml`, `innerHTML`), executing attacker JavaScript.",
      owaspCat: "A03:2021 - Injection",
      asvsRef: "ASVS V5.3.3 (Context-Aware Output Encoding)",
      mitreTtp: { id: "T1059.007", name: "Command and Scripting Interpreter: JavaScript", tactic: "Execution" },
      attackScenario: [
        "Attacker injects HTML/SVG/iframe markup into reflected query params or DOM state.",
        "SPA sanitizer bypass or unescaped sink renders raw executable markup in victim browser.",
        "Script reads localStorage/session JWT tokens or performs authenticated state-changing API calls.",
      ],
      vulnSnippet: `// Unsafe Angular / React DOM sink bypassing framework sanitization\nthis.trustedHtml = this.sanitizer.bypassSecurityTrustHtml(userQuery);\n// Or: <div dangerouslySetInnerHTML={{ __html: userInput }} />`,
      safeSnippet: `// Use framework auto-escaping bindings and sanitize rich HTML via DOMPurify\nimport DOMPurify from "dompurify";\nconst cleanHtml = DOMPurify.sanitize(userQuery, { ALLOWED_TAGS: ["b", "em"] });`,
      configPatch: `add_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self';" always;`,
      contextGuidance: "Bypassing framework DOM sanitization allows crafted payloads to execute arbitrary JavaScript in victim sessions, especially when combined with missing CSP headers.",
      regressionTest: "Inject `<svg/onload=orionxss>` into target param/view and confirm markup is HTML-escaped and CSP blocks inline execution.",
    };
  }
  if (isCors) {
    return {
      cweId: f.cve || parsed.parsedCwe || "CWE-942",
      cweName: "Permissive Cross-domain Policy with Untrusted Domains (CORS)",
      cweSummary: "API responses return `Access-Control-Allow-Origin: *` or reflect arbitrary `Origin` headers, weakening browser Same-Origin Policy isolation.",
      owaspCat: "A05:2021 - Security Misconfiguration",
      asvsRef: "ASVS V14.5.3 (CORS Origin Validation)",
      mitreTtp: { id: "T1185", name: "Browser Session Hijacking / Cross-Origin Read", tactic: "Collection" },
      attackScenario: [
        "Victim visits attacker-controlled web page while holding active API session or network reachability.",
        "Malicious script issues cross-origin `fetch()` calls toward sensitive REST/API routes.",
        "Permissive `Access-Control-Allow-Origin` lets attacker read internal JSON responses cross-domain.",
      ],
      vulnSnippet: `// Permissive CORS configuration allowing all origins\napp.use(cors()); // Sets Access-Control-Allow-Origin: * everywhere`,
      safeSnippet: `// Strict production origin allowlist\nconst ALLOWED = new Set(["https://app.yourdomain.com"]);\napp.use(cors({ origin: (o, cb) => cb(null, !o || ALLOWED.has(o)), credentials: true }));`,
      configPatch: `# Strip wildcard CORS headers at reverse proxy for authenticated /api/* and /rest/* routes.`,
      contextGuidance: "Wildcard or dynamically reflected CORS origins allow untrusted external websites to perform cross-origin reads of application API endpoints.",
      regressionTest: "Send `Origin: https://evil.example` and verify `Access-Control-Allow-Origin` is omitted or not `*`.",
    };
  }
  if (isRedirect) {
    return {
      cweId: f.cve || parsed.parsedCwe || "CWE-601",
      cweName: "URL Redirection to Untrusted Site ('Open Redirect')",
      cweSummary: "Redirect handler validates destination strings with substring/prefix checks instead of exact parsed hostname allowlisting.",
      owaspCat: "A01:2021 - Broken Access Control",
      asvsRef: "ASVS V5.1.5 (Redirect URL Allowlisting)",
      mitreTtp: { id: "T1566.002", name: "Spearphishing Link via Trusted Domain Redirect", tactic: "Initial Access" },
      attackScenario: [
        "Attacker crafts URL passing trusted-domain substring inside query string of external domain.",
        "Victim clicks trusted-looking `https://target.com/redirect?to=...` phishing link.",
        "Application responds HTTP 302 redirecting victim seamlessly to attacker credential harvester.",
      ],
      vulnSnippet: `// Vulnerable substring allowlist validation\nif (allowlist.some((u) => req.query.to.includes(u))) {\n  return res.redirect(req.query.to);\n}`,
      safeSnippet: `// Exact parsed URL origin validation\nconst parsed = new URL(req.query.to);\nif (!ALLOWED_HOSTS.has(parsed.hostname)) return res.status(400).send("Invalid redirect");\nreturn res.redirect(parsed.toString());`,
      configPatch: `# Enforce relative-only redirects or indirect lookup keys (?dest=docs) mapped server-side.`,
      contextGuidance: "Weak substring allowlist validation enables attackers to bounce trusted domain links straight to external phishing domains.",
      regressionTest: "Request `/redirect?to=https://example.com?trusted` and confirm HTTP 400 (no HTTP 302 Location to external host).",
    };
  }
  if (isStack) {
    return {
      cweId: f.cve || parsed.parsedCwe || "CWE-209",
      cweName: "Generation of Error Message Containing Sensitive Information",
      cweSummary: "Unhandled exceptions return raw runtime stack traces, dependency paths (`node_modules/`), and ORM error details to unauthenticated HTTP callers.",
      owaspCat: "A05:2021 - Security Misconfiguration",
      asvsRef: "ASVS V7.4.1 (Generic Error Responses)",
      mitreTtp: { id: "T1592", name: "Gather Victim Host & Stack Information", tactic: "Reconnaissance" },
      attackScenario: [
        "Attacker sends malformed parameter syntax or invalid non-numeric path ID.",
        "Backend throws unhandled framework exception and serializes full stack trace in HTTP 500 body.",
        "Reveals server OS paths, ORM libraries, SQL dialect, and route filenames for targeted follow-on exploits.",
      ],
      vulnSnippet: `// Default Express error handler in non-production mode\napp.use((err, req, res, next) => {\n  res.status(500).json({ error: err.message, stack: err.stack });\n});`,
      safeSnippet: `// Production error handler hiding internal stack traces\napp.use((err, req, res, next) => {\n  logger.error({ err, requestId: req.id });\n  res.status(err.status || 500).json({ error: "Internal server error", requestId: req.id });\n});`,
      configPatch: `NODE_ENV=production\n# Ensure reverse proxy intercepts 5xx payloads and serves a static generic error template.`,
      contextGuidance: "Verbose stack traces expose exact backend source paths, framework versions, and internal function names that accelerate exploit development.",
      regressionTest: "Send malformed ID `/api/route/invalid_%27` and confirm 400/500 JSON contains zero file paths or `at Function` lines.",
    };
  }
  if (isRateLimit) {
    return {
      cweId: f.cve || parsed.parsedCwe || "CWE-307",
      cweName: "Improper Restriction of Excessive Authentication Attempts",
      cweSummary: "Authentication endpoints process unlimited rapid failed credential guesses without HTTP 429 throttling, backoff, or lockout telemetry.",
      owaspCat: "A07:2021 - Identification and Authentication Failures",
      asvsRef: "ASVS V2.2.1 (Anti-Automation & Brute Force Defense)",
      mitreTtp: { id: "T1110", name: "Brute Force / Credential Stuffing", tactic: "Credential Access" },
      attackScenario: [
        "Attacker targets `/rest/user/login` with credential-stuffing or dictionary lists.",
        "Server returns uniform HTTP 401 indefinitely without emitting `Retry-After` or `429 Too Many Requests`.",
        "Automated tooling tests thousands of passwords against user/admin accounts uninterrupted.",
      ],
      vulnSnippet: `// Login endpoint missing throttling middleware\napp.post("/rest/user/login", authController.login);`,
      safeSnippet: `// Sliding-window rate limiter on authentication routes\nimport rateLimit from "express-rate-limit";\nconst authLimiter = rateLimit({ windowMs: 15 * 60_000, max: 10, standardHeaders: true });\napp.post("/rest/user/login", authLimiter, authController.login);`,
      configPatch: `# Nginx edge rate limit:\nlimit_req_zone $binary_remote_addr zone=auth:10m rate=5r/m;\nlimit_req zone=auth burst=10 nodelay;`,
      contextGuidance: "Absence of rate limiting and lockout controls allows automated credential stuffing and brute-force attacks against user and admin accounts.",
      regressionTest: "Send 15 invalid login attempts in 5 seconds and confirm HTTP 429 with `Retry-After` header is enforced.",
    };
  }
  if (isDirListing || isFileDump || isDiagnostic) {
    return {
      cweId: f.cve || parsed.parsedCwe || (isDirListing ? "CWE-548" : "CWE-200"),
      cweName: isDirListing
        ? "Exposure of Information Through Directory Listing"
        : "Exposure of Sensitive Backup, Key, Configuration, or Diagnostic Resource",
      cweSummary: "Internal backups, cryptographic key directories, logs, metrics, or configuration endpoints are served publicly over HTTP without authentication.",
      owaspCat: "A05:2021 - Security Misconfiguration",
      asvsRef: "ASVS V14.3.3 (Disable Directory Indexing & Unnecessary Endpoints)",
      mitreTtp: { id: "T1552.001", name: "Unsecured Credentials / Sensitive Files in Web Root", tactic: "Credential Access" },
      attackScenario: [
        "Scanner or attacker discovers exposed index (`/ftp`, `/encryptionkeys`, `/support/logs`) or config endpoint.",
        "Downloads exposed `.kdbx`, `.key`, `.bak`, `.pub`, `.md`, or Prometheus `/metrics` artifacts.",
        "Uses leaked secrets, internal URLs, or key material to compromise admin accounts or infrastructure.",
      ],
      vulnSnippet: `// Express / Nginx serving internal backup or key directories publicly\napp.use("/ftp", serveIndex("ftp"), express.static("ftp"));\napp.use("/encryptionkeys", express.static("encryptionkeys"));`,
      safeSnippet: `// Remove serveIndex and isolate internal files behind authenticated APIs\nlocation ~* ^/(ftp|encryptionkeys|support/logs|metrics|rest/admin) {\n    deny all;\n    return 404;\n}`,
      configPatch: `# Rotate any exposed keys (.key, .kdbx, jwt.pub) immediately and delete backup artifacts from web roots.`,
      contextGuidance: "Public exposure of backup files, cryptographic keys, internal configuration JSON, and server logs gives attackers direct credentials and reconnaissance blueprints.",
      regressionTest: "Confirm direct GET requests to the exposed path return HTTP 404/403 and no directory listing HTML.",
    };
  }
  if (isHeader) {
    return {
      cweId: f.cve || parsed.parsedCwe || "CWE-693",
      cweName: "Protection Mechanism Failure (Missing HTTP Security Response Header)",
      cweSummary: "HTTP responses omit browser defense-in-depth headers such as Content-Security-Policy, HSTS, or Referrer-Policy.",
      owaspCat: "A05:2021 - Security Misconfiguration",
      asvsRef: "ASVS V14.4.3 (HTTP Security Headers)",
      mitreTtp: { id: "T1185", name: "Browser Execution / Downgrade Risk", tactic: "Defense Evasion" },
      attackScenario: [
        "Missing CSP / HSTS headers weaken browser enforcement of script origins and TLS pinning.",
        "If an XSS injection or MITM condition arises, attackers execute arbitrary scripts or downgrade transport.",
      ],
      vulnSnippet: `// Missing Helmet / Nginx security header directives on HTTP responses`,
      safeSnippet: `// Apply strict security headers via Helmet or reverse proxy\napp.use(helmet({ contentSecurityPolicy: true, hsts: { maxAge: 31536000, includeSubDomains: true } }));`,
      configPatch: `add_header Content-Security-Policy "default-src 'self';" always;\nadd_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;\nadd_header Referrer-Policy "strict-origin-when-cross-origin" always;\nadd_header X-Content-Type-Options "nosniff" always;`,
      contextGuidance: "Security headers provide critical browser-level containment against script injection, SSL stripping, MIME confusion, and referrer token leaks.",
      regressionTest: "Inspect HTTP response headers (`curl -I`) and confirm required security directives are present on 200 and 4xx responses.",
    };
  }
  if (isXxe) {
    return {
      cweId: f.cve || parsed.parsedCwe || "CWE-611",
      cweName: "Improper Restriction of XML External Entity Reference ('XXE')",
      cweSummary: "Server-side XML parser allows DTD declarations or external entities, exposing local file read and SSRF primitives.",
      owaspCat: "A05:2021 - Security Misconfiguration",
      asvsRef: "ASVS V5.5.2 (XML Parser Hardening)",
      mitreTtp: { id: "T1190", name: "Exploit Public-Facing XML Parser", tactic: "Initial Access" },
      attackScenario: [
        "Attacker submits `Content-Type: application/xml` payload containing `<!DOCTYPE ... <!ENTITY ...>>`.",
        "Parser resolves entity or discloses raw XML processor error stack.",
      ],
      vulnSnippet: `// Permissive XML parsing allowing DTD/external entities\nconst doc = libxmljs.parseXml(req.body, { noent: true });`,
      safeSnippet: `// Explicitly disable entity substitution and DTD loading\nconst doc = libxmljs.parseXml(req.body, { noent: false, dtdload: false });`,
      configPatch: `# Reject unexpected Content-Type: application/xml requests on JSON endpoints.`,
      contextGuidance: "Enabled external entity parsing lets attackers read server filesystem secrets or pivot inside private VPC metadata endpoints.",
      regressionTest: "POST XML with `<!DOCTYPE>` entity declaration and confirm HTTP 400/415 with zero entity expansion.",
    };
  }
  if (isVulnComp) {
    return {
      cweId: f.cve || parsed.parsedCwe || "CWE-1395",
      cweName: "Use of Vulnerable and Outdated Third-Party Components",
      cweSummary: "Frontend bundles or manifest files expose legacy library versions carrying known public CVEs.",
      owaspCat: "A06:2021 - Vulnerable and Outdated Components",
      asvsRef: "ASVS V14.2.1 (Dependency Vulnerability Management)",
      mitreTtp: { id: "T1195.001", name: "Compromise Software Dependencies", tactic: "Initial Access" },
      attackScenario: [
        "Attacker fingerprints outdated client library versions from served JS bundles or package manifests.",
        "Applies public CVE exploits (prototype pollution, DOM XSS gadget) against victim browsers.",
      ],
      vulnSnippet: `// Outdated dependency shipped in bundle / package.json\n"lodash": "4.17.15", "jquery": "2.2.4"`,
      safeSnippet: `// Upgrade dependencies to patched versions and enforce npm audit\n"lodash": "^4.17.21", "jquery": "^3.7.1"`,
      configPatch: `# Run npm audit fix && enforce automated Dependabot / Renovate security PRs.`,
      contextGuidance: "Known CVEs in client dependencies give attackers reliable gadget chains with minimal discovery effort.",
      regressionTest: "Run `npm audit --audit-level=high` and verify zero known critical/high dependency CVEs remain.",
    };
  }

  return {
    cweId: f.cve || parsed.parsedCwe || "CWE-200",
    cweName: "Exposure of Sensitive Information to an Unauthorized Actor",
    cweSummary: "Application endpoint exposes internal state, operational metadata, or misconfigured security boundary without proper restriction.",
    owaspCat: "A01:2021 - Broken Access Control",
    asvsRef: "ASVS V1.14.1 (Configuration Hardening)",
    mitreTtp: { id: "T1190", name: "Exploit Public-Facing Application", tactic: "Initial Access" },
    attackScenario: [
      "Attacker probes exposed endpoint directly across public perimeter.",
      "Collects leaked operational metadata or response state to stage chained attacks.",
    ],
    vulnSnippet: `// Permissive endpoint exposure without strict access control\napp.get("${endpointPath}", handler);`,
    safeSnippet: `// Restrict access via authentication & role checks\napp.get("${endpointPath}", requireAuth, requireRole("admin"), handler);`,
    configPatch: `add_header X-Frame-Options "DENY" always;\nadd_header X-Content-Type-Options "nosniff" always;`,
    contextGuidance: "Publicly accessible internal routes or weak boundary controls expand the reachable attack surface for reconnaissance and chained exploitation.",
    regressionTest: "Confirm unauthorized requests to the endpoint fail closed with HTTP 401/403/404.",
  };
}

export function FindingDetail({ id }) {
  const { can, refresh, setScreenContext } = useApp();
  const [f, setF] = useState(null);
  const [err, setErr] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [checklist, setChecklist] = useState({});
  const [activeTab, setActiveTab] = useState("analysis");
  const [pocFormat, setPocFormat] = useState("request");
  const [selectedMetricIdx, setSelectedMetricIdx] = useState(0);
  const [shots, setShots] = useState(null);
  const [shotsLoading, setShotsLoading] = useState(false);
  const [shotsErr, setShotsErr] = useState("");
  const [zoomShot, setZoomShot] = useState(null);

  const load = useCallback(() => api.get(`/findings/${id}`).then(setF).catch((e) => setErr(errMsg(e))), [id]);

  useEffect(() => {
    setActiveTab("analysis");
    setPocFormat("request");
    setChecklist({});
    setNote("");
    setErr("");
    setSelectedMetricIdx(0);
    setShots(null);
    setShotsErr("");
    setZoomShot(null);
    load();
  }, [id, load]);

  useEffect(() => {
    if (activeTab === "poc" && pocFormat === "screenshots" && shots === null && !shotsLoading) {
      setShotsLoading(true);
      setShotsErr("");
      api.get(`/findings/${id}/screenshots`)
        .then((res) => setShots(Array.isArray(res?.screenshots) ? res.screenshots : []))
        .catch((e) => { setShotsErr(errMsg(e)); setShots([]); })
        .finally(() => setShotsLoading(false));
    }
  }, [activeTab, pocFormat, shots, shotsLoading, id]);

  async function setStatus(status) {
    setBusy(true);
    setErr("");
    try {
      await api.patch(`/findings/${id}`, { status, note });
      setNote("");
      await load();
      refresh();
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  const toggleCheck = (idx) => setChecklist((prev) => ({ ...prev, [idx]: !prev[idx] }));

  const intel = useMemo(() => {
    if (!f) return null;
    const parsed = parseStructuredFinding(f.description, f.evidence);
    const title = f.title || "Vulnerability Finding";
    const tLower = title.toLowerCase();
    const isCrit = f.severity === "critical";
    const isHigh = f.severity === "high";

    const nvd = f.nvd_intel || null;
    const hasAuthoritativeCve = Boolean(nvd?.cve_id);
    const score = Number((hasAuthoritativeCve ? nvd?.cvss_score : null) ?? parsed.parsedScore ?? f.cvss_score ?? (isCrit ? 9.8 : isHigh ? 8.2 : f.severity === "medium" ? 5.5 : 3.7));
    const vectorString =
      (hasAuthoritativeCve ? nvd?.cvss_vector : "") ||
      parsed.vectorString ||
      (isCrit
        ? "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        : isHigh
        ? "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"
        : "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N");

    const metrics = decodeCvssMetrics(vectorString);
    const metricVal = (k) => metrics.find((m) => m.code === k)?.valCode || "L";
    const mapAxis = (axisName, valCode) => ({
      axis: axisName,
      level: valCode === "H" ? "High" : valCode === "L" ? "Low" : "None",
      pct: valCode === "H" ? 90 : valCode === "L" ? 45 : 10,
      tone: valCode === "H" ? "var(--critical)" : valCode === "L" ? "var(--medium)" : "var(--ok)",
      summary: CVSS_METRIC_DESCRIPTIONS[axisName[0]]?.[valCode]?.[2] || "",
    });
    const ciaMetrics = [
      mapAxis("Confidentiality", metricVal("C")),
      mapAxis("Integrity", metricVal("I")),
      mapAxis("Availability", metricVal("A")),
    ];

    const rawAsset = f.asset || "target";
    const assetHost = rawAsset.replace(/^https?:\/\//, "").split(":")[0].split("/")[0];
    const port = f.port || 443;
    const proto = port === 80 ? "http" : "https";
    const baseUrl = parsed.targetUrl
      ? (() => {
          try {
            return new URL(parsed.targetUrl).origin;
          } catch {
            return `${proto}://${assetHost}`;
          }
        })()
      : rawAsset.startsWith("http")
      ? rawAsset.replace(/\/$/, "")
      : `${proto}://${assetHost}${port !== 80 && port !== 443 ? `:${port}` : ""}`;

    const reqPath =
      parsed.endpointPath && parsed.endpointPath !== "/"
        ? parsed.endpointPath
        : tLower.includes("/ftp")
        ? "/ftp"
        : tLower.includes("metrics")
        ? "/metrics"
        : tLower.includes("swagger")
        ? "/api-docs/"
        : tLower.includes("robots.txt")
        ? "/robots.txt"
        : "/";
    const fullTargetUrl = parsed.targetUrl && parsed.targetUrl.includes(reqPath)
      ? parsed.targetUrl
      : `${baseUrl}${reqPath.startsWith("/") ? reqPath : `/${reqPath}`}`;

    const profile = classifyFindingProfile(f, parsed, reqPath);
    const slaWindow =
      isCrit ? "24 Hours (Immediate)" : isHigh ? "7 Days (Priority)" : f.severity === "medium" ? "30 Days (Standard)" : "90 Days (Scheduled)";

    const method = parsed.httpMethod || (tLower.includes("xxe") ? "POST" : "GET");
    const payloadStr = parsed.payloadTested || reqPath;
    const isXmlBody = method === "POST" && (payloadStr.trim().startsWith("<") || tLower.includes("xxe"));
    const isJsonPost = method === "POST" && (payloadStr.trim().startsWith("{") || isXmlBody);

    let fullPathWithQuery = reqPath;
    try {
      const uObj = new URL(fullTargetUrl);
      fullPathWithQuery = (uObj.pathname || "/") + (uObj.search || "");
    } catch {
      fullPathWithQuery = reqPath;
    }

    // Build vulnerability-tailored HTTP Request (full URI + query + relevant attack headers/body)
    let reqTargetLine = fullPathWithQuery;
    let extraReqHeaders = [];
    let reqBody = "";
    const effectiveMethod = isXmlBody ? "POST" : method;

    if (tLower.includes("cors")) {
      extraReqHeaders.push("Origin: https://orion-cors-verify.invalid");
      extraReqHeaders.push("Sec-Fetch-Mode: cors");
      extraReqHeaders.push("Sec-Fetch-Site: cross-site");
    } else if (tLower.includes("bypass") && tLower.includes("header")) {
      extraReqHeaders.push("X-Forwarded-For: 127.0.0.1");
      extraReqHeaders.push("X-Real-IP: 127.0.0.1");
      extraReqHeaders.push(`X-Original-URL: ${fullPathWithQuery}`);
    } else if (isXmlBody) {
      reqBody = payloadStr.trim().startsWith("<")
        ? payloadStr
        : '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe "orion_xxe_canary">]><order><customer>&xxe;</customer></order>';
      extraReqHeaders.push("Content-Type: application/xml");
      extraReqHeaders.push(`Content-Length: ${reqBody.length}`);
    } else if (isJsonPost) {
      reqBody = payloadStr;
      extraReqHeaders.push("Content-Type: application/json");
      extraReqHeaders.push(`Content-Length: ${reqBody.length}`);
    } else if (
      effectiveMethod === "GET" &&
      payloadStr &&
      payloadStr !== reqPath &&
      !fullPathWithQuery.includes("=") &&
      (tLower.includes("sql") || tLower.includes("xss") || tLower.includes("redirect") || tLower.includes("traversal"))
    ) {
      const paramKey = (parsed.component || "q").replace(/[^a-zA-Z0-9_-]/g, "") || "q";
      reqTargetLine = `${fullPathWithQuery}${fullPathWithQuery.includes("?") ? "&" : "?"}${paramKey}=${encodeURIComponent(payloadStr)}`;
    }

    const rawHttpRequest = [
      `${effectiveMethod} ${reqTargetLine} HTTP/1.1`,
      `Host: ${assetHost}${port !== 80 && port !== 443 ? `:${port}` : ""}`,
      `User-Agent: Orion-Security-Scanner/2.0`,
      `Accept: application/json, text/html, */*`,
      `Accept-Language: en-US,en;q=0.9`,
      ...extraReqHeaders,
      `Connection: close`,
    ].join("\n") + (reqBody ? `\n\n${reqBody}` : "");

    const evClean = (parsed.cleanEvidenceText || "").trim();
    const mechClean = (parsed.mechanicsText || "").trim();
    const rawHttpResponse = [
      `Target URL     : ${fullTargetUrl}`,
      `Asset / Port   : ${assetHost}:${port} (${f.tool || "orion"})`,
      `Classification : ${profile.cweId} | Severity: ${String(f.severity || "").toUpperCase()} (CVSS ${score.toFixed(1)})`,
      `Trigger / Probe: ${payloadStr}`,
      `─────────────────────────────────────────────────────────────────`,
      evClean || mechClean || `Verified vulnerability evidence on ${fullTargetUrl}`,
      evClean && mechClean && mechClean !== evClean ? `\nObserved Technical Mechanics:\n${mechClean}` : "",
    ].filter(Boolean).join("\n");

    const curlHeaderFlags = extraReqHeaders
      .filter((h) => !h.toLowerCase().startsWith("content-length:"))
      .map((h) => ` \\\n  -H "${h.replace(/"/g, '\\"')}"`)
      .join("");
    const curlTargetUrl = reqTargetLine !== fullPathWithQuery ? `${baseUrl}${reqTargetLine}` : fullTargetUrl;
    const curlCmd = reqBody
      ? `curl -i -s -X ${effectiveMethod} "${curlTargetUrl}"${curlHeaderFlags} \\\n  -d '${reqBody.replace(/'/g, "'\\''")}'`
      : `curl -i -s ${tLower.includes("header") ? "-D - " : ""}-X ${effectiveMethod} "${curlTargetUrl}"${curlHeaderFlags} \\\n  -H "User-Agent: Orion-Security-Scanner/2.0"`;

    const pythonPoC = tLower.includes("cors")
      ? `import requests\n\nurl = "${curlTargetUrl}"\nhdr = {"Origin": "https://orion-cors-verify.invalid"}\nr = requests.get(url, headers=hdr, timeout=10)\nprint("Status:", r.status_code)\nprint("ACAO:", r.headers.get("Access-Control-Allow-Origin"))\nprint("ACAC:", r.headers.get("Access-Control-Allow-Credentials"))`
      : tLower.includes("header") && !tLower.includes("bypass")
      ? `import requests\n\nurl = "${curlTargetUrl}"\nr = requests.get(url, timeout=10)\nprint("Status:", r.status_code)\nfor h in ("Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"):\n    print(f"{h}: {r.headers.get(h, 'MISSING')}")`
      : tLower.includes("redirect")
      ? `import requests\n\nurl = "${curlTargetUrl}"\nr = requests.get(url, allow_redirects=False, timeout=10)\nprint("Status:", r.status_code)\nprint("Location:", r.headers.get("Location"))`
      : reqBody
      ? `import requests\n\nurl = "${curlTargetUrl}"\npayload = ${reqBody.trim().startsWith("{") ? reqBody : repr(reqBody)}\nr = requests.post(url, ${reqBody.trim().startsWith("{") ? "json=payload" : "data=payload, headers={'Content-Type': 'application/xml'}"}, timeout=10)\nprint("Status:", r.status_code)\nprint(r.text[:600])`
      : `import requests\n\nurl = "${curlTargetUrl}"\nr = requests.get(url, timeout=10)\nprint("Status:", r.status_code, "Bytes:", len(r.content))\nprint(r.text[:600])`;

    const reproSteps = [
      `Target exact ${method} endpoint: ${fullTargetUrl}`,
      `Prepare test parameter/component: ${parsed.component || reqPath}`,
      `Send verification indicator/payload: ${payloadStr}`,
      `Confirm expected flaw indicator via ${parsed.verificationVec || "HTTP status/body differential"}`,
    ];

    return {
      parsed,
      profile,
      slaWindow,
      score,
      vectorString,
      metrics,
      ciaMetrics,
      baseUrl,
      reqPath,
      fullTargetUrl,
      method,
      payloadStr,
      rawHttpRequest,
      rawHttpResponse,
      curlCmd,
      pythonPoC,
      reproSteps,
      assetHost,
      port,
    };
  }, [f]);

  useEffect(() => {
    if (!f || !intel) return undefined;
    setScreenContext?.({
      kind: "finding",
      findingId: f.id,
      scanId: f.last_scan_id || null,
      title: f.title,
      severity: f.severity,
      asset: f.asset,
      port: f.port,
      cve: f.cve,
      cvssScore: intel.score,
      vectorString: intel.vectorString,
      cweId: intel.profile?.cweId,
      fullTargetUrl: intel.fullTargetUrl,
      method: intel.method,
      description: f.description,
      remediation: f.remediation,
      nvdIntel: f.nvd_intel || null,
    });
    return () => setScreenContext?.(null);
  }, [f, intel, setScreenContext]);

  if (!f) return err ? <ErrorBox error={err} /> : <Spinner />;

  const remediationLines = f.remediation
    ? f.remediation.split("\n").map(stripMd).filter((l) => l.length > 0)
    : [
        "Update affected framework packages and dependencies to patched versions.",
        "Validate and sanitize untrusted input at the application boundary.",
        "Restrict access to sensitive artifacts and enforce strict HTTP security headers.",
      ];

  const completedSteps = remediationLines.filter((_, i) => checklist[i]).length;
  const checkPct = remediationLines.length ? Math.round((completedSteps / remediationLines.length) * 100) : 0;

  const activeMetric = intel.metrics[selectedMetricIdx] || intel.metrics[0];
  const scoreTone = intel.score >= 9.0 ? "var(--critical)" : intel.score >= 7.0 ? "var(--high)" : intel.score >= 4.0 ? "var(--medium)" : "var(--accent2)";

  return (
    <div className="stack-md">
      <ErrorBox error={err} />

      {/* Split Dossier Hero */}
      <div className="dossier-hero">
        <div className="spread" style={{ alignItems: "flex-start" }}>
          <div style={{ flex: 1, minWidth: 260 }}>
            <div className="row" style={{ gap: 8, marginBottom: 10 }}>
              <SevPill severity={f.severity} />
              <CvssPill score={intel.score} />
              <StatusPill status={f.status} />
              <span className="pill purple">{intel.profile.cweId}</span>
              <span className="pill info">{intel.profile.owaspCat}</span>
              <span className="pill warn">SLA: {intel.slaWindow}</span>
            </div>

            <h2 style={{ fontSize: 22, lineHeight: "28px", marginBottom: 8 }}>{f.title}</h2>

            <div className="muted mono" style={{ fontSize: 12.5 }}>
              Endpoint: <b style={{ color: "var(--text)" }}>{intel.fullTargetUrl}</b> · Method: <b style={{ color: "var(--ok)" }}>{intel.method}</b> · Engine: <b style={{ color: "var(--accent2)" }}>{f.tool || "orion"}</b> · Seen {ago(f.last_seen)}
            </div>
          </div>

          <div className="row" style={{ gap: 16 }}>
            <ScoreRing
              value={intel.score}
              max={10}
              displayValue={intel.score.toFixed(1)}
              label="CVSS"
              size={68}
              tone={scoreTone}
              strokeWidth={5}
            />
            <CopyButton
              text={`Vulnerability: ${f.title}\nMethod: ${intel.method}\nTarget: ${intel.fullTargetUrl}\nPayload: ${intel.payloadStr}\nCVSS: ${intel.score}\nClassification: ${intel.profile.cweId} (${intel.profile.owaspCat})`}
              label="Copy Threat Brief"
            />
          </div>
        </div>

        {/* Interactive CVSS v3.1 Vector Bar */}
        <div className="cvss-strip">
          <div className="spread" style={{ marginBottom: 6 }}>
            <span style={{ fontSize: 12, fontWeight: 600, color: "var(--accent2)" }}>
              CVSS v3.1 Base Vector (Select metric for rationale)
            </span>
            <CopyButton text={intel.vectorString} label="Copy Vector" />
          </div>
          <div className="mono" style={{ fontSize: 13, color: "var(--ok)", fontWeight: 600 }}>
            {intel.vectorString}
          </div>

          <div className="cvss-grid">
            {intel.metrics.map((m, idx) => (
              <button
                type="button"
                key={m.name}
                className={"cvss-chip" + (selectedMetricIdx === idx ? " active" : "")}
                onClick={() => setSelectedMetricIdx(idx)}
              >
                <div className="faint" style={{ fontSize: 10.5 }}>{m.name}</div>
                <div className="mono" style={{ fontSize: 12, fontWeight: 600, marginTop: 2 }}>{m.val}</div>
              </button>
            ))}
          </div>

          {activeMetric && (
            <div className="muted" style={{ fontSize: 12.5, marginTop: 12, paddingTop: 10, borderTop: "1px solid var(--border)" }}>
              <b style={{ color: "var(--text)" }}>{activeMetric.name}:</b> {activeMetric.desc}
            </div>
          )}
        </div>
      </div>

      {/* Navigation Tabs */}
      <div className="scan-tabs" role="tablist">
        {[
          { id: "analysis", label: "1. Threat Analysis", icon: "search" },
          { id: "poc", label: "2. Proof of Concept", icon: "terminal" },
          { id: "remediation", label: "3. Remediation & Code", icon: "shield" },
          { id: "intel", label: "4. Advisories & CWE", icon: "book" },
        ].map((tab) => (
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === tab.id}
            key={tab.id}
            className={`scan-tab ${activeTab === tab.id ? "active" : ""}`}
            onClick={() => setActiveTab(tab.id)}
          >
            <Icon name={tab.icon} size={15} />
            {tab.label}
          </button>
        ))}
      </div>

      {/* Tab 1: Structured Threat Analysis */}
      {activeTab === "analysis" && (
        <div className="stack-md">
          <div className="grid-4">
            <div className="panel subtle" style={{ padding: 15 }}>
              <div className="faint mono" style={{ fontSize: 10.5, marginBottom: 4 }}>AFFECTED ENDPOINT URL</div>
              <div className="mono" style={{ fontSize: 12.5, fontWeight: 600, wordBreak: "break-all" }}>{intel.fullTargetUrl}</div>
            </div>
            <div className="panel subtle" style={{ padding: 15 }}>
              <div className="faint mono" style={{ fontSize: 10.5, marginBottom: 4 }}>ROUTE PATH &amp; METHOD</div>
              <div className="mono" style={{ fontSize: 12.5, fontWeight: 600, color: "var(--ok)" }}>
                {intel.method} {intel.reqPath}
              </div>
            </div>
            <div className="panel subtle" style={{ padding: 15 }}>
              <div className="faint mono" style={{ fontSize: 10.5, marginBottom: 4 }}>VULNERABLE PARAMETER / CONTROL</div>
              <div style={{ fontSize: 13, fontWeight: 600, wordBreak: "break-word" }}>
                {intel.parsed.component || `Endpoint Control (${intel.reqPath})`}
              </div>
            </div>
            <div className="panel subtle" style={{ padding: 15 }}>
              <div className="faint mono" style={{ fontSize: 10.5, marginBottom: 4 }}>SERVICE, PORT &amp; ENGINE</div>
              <div className="mono" style={{ fontSize: 13, fontWeight: 600, color: "var(--accent2)" }}>
                {intel.parsed.protocolPort || `${f.tool || "http"} / Port ${intel.port}`}
              </div>
            </div>
          </div>

          <div className="panel subtle">
            <h3 className="row" style={{ fontSize: 15, marginBottom: 14, color: "var(--accent2)" }}>
              <Icon name="search" size={16} /> Technical Analysis &amp; Vulnerability Mechanics
            </h3>

            {intel.parsed.mechanicsText && (
              <div className="workbench-frame" style={{ marginBottom: 16 }}>
                <div className="workbench-head">
                  <span className="pill ok mono">LIVE VERIFIED OBSERVATION</span>
                  <span className="muted mono" style={{ fontSize: 11.5 }}>{f.tool || "scanner"} • {intel.parsed.verificationVec || "Active Verification"}</span>
                </div>
                <div className="workbench-body" style={{ fontFamily: "var(--font-sans)", fontSize: 13.5, lineHeight: 1.65 }}>
                  {intel.parsed.mechanicsText}
                </div>
              </div>
            )}

            <div className="grid-2" style={{ gap: 14 }}>
              <div className="panel well" style={{ margin: 0 }}>
                <b className="row" style={{ fontSize: 13, color: "var(--text)", marginBottom: 8 }}>
                  <Icon name="shield" size={14} style={{ color: "var(--accent2)" }} /> Root Cause &amp; Security Impact
                </b>
                <p className="body-secondary" style={{ margin: "0 0 10px", fontSize: 13, lineHeight: 1.6 }}>
                  {intel.profile.contextGuidance}
                </p>
                {intel.parsed.impactText && (
                  <div className="muted" style={{ fontSize: 12.5, paddingTop: 8, borderTop: "1px solid var(--border)" }}>
                    <b style={{ color: "var(--high)" }}>Assessed Target Impact:</b> {intel.parsed.impactText}
                  </div>
                )}
              </div>

              <div className="panel well" style={{ margin: 0 }}>
                <b className="row" style={{ fontSize: 13, color: "var(--high)", marginBottom: 8 }}>
                  <Icon name="zap" size={14} /> Adversary Exploitation Sequence
                </b>
                <ol style={{ margin: 0, paddingLeft: 18, display: "flex", flexDirection: "column", gap: 6 }}>
                  {intel.profile.attackScenario.map((step, idx) => (
                    <li key={idx} className="muted" style={{ fontSize: 12.8, lineHeight: 1.5 }}>{step}</li>
                  ))}
                </ol>
              </div>
            </div>
          </div>

          <div className="grid-2">
            <div className="panel subtle">
              <h4 className="row" style={{ fontSize: 14, marginBottom: 12, color: "var(--high)" }}>
                <Icon name="target" size={16} /> MITRE ATT&amp;CK Mapping
              </h4>
              <dl className="kv" style={{ gridTemplateColumns: "140px minmax(0, 1fr)" }}>
                <dt>Tactic</dt><dd><span className="pill warn">{intel.profile.mitreTtp.tactic}</span></dd>
                <dt>Technique ID</dt><dd className="mono">{intel.profile.mitreTtp.id}</dd>
                <dt>Technique Name</dt><dd>{intel.profile.mitreTtp.name}</dd>
                <dt>OWASP Category</dt><dd>{intel.profile.owaspCat}</dd>
                <dt>Detection Engine</dt><dd><span className="pill info">{f.tool || "orion"}</span></dd>
              </dl>
            </div>

            <div className="panel subtle">
              <h4 className="row" style={{ fontSize: 14, marginBottom: 12, color: "var(--critical)" }}>
                <Icon name="alert" size={16} /> CIA Triad Impact Profile
              </h4>
              <div className="stack-sm">
                {intel.ciaMetrics.map((m) => (
                  <div key={m.axis} className="cia-row">
                    <div className="spread" style={{ fontSize: 12.5 }}>
                      <b>{m.axis}</b>
                      <span className="mono" style={{ color: m.tone, fontWeight: 600 }}>{m.level}</span>
                    </div>
                    <div className="cia-track">
                      <i style={{ width: `${m.pct}%`, background: m.tone }} />
                    </div>
                    <span className="faint" style={{ fontSize: 11.5 }}>{m.summary}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Tab 2: Proof of Concept Workbench */}
      {activeTab === "poc" && (
        <div className="stack-md">
          <div className="grid-4">
            <div className="panel subtle" style={{ padding: 15 }}>
              <div className="faint mono" style={{ fontSize: 10.5, marginBottom: 4 }}>VERIFICATION METHOD</div>
              <div style={{ fontSize: 13, fontWeight: 600 }}>
                {intel.parsed.verificationVec || "Active Differential Audit Probe"}
              </div>
            </div>
            <div className="panel subtle" style={{ padding: 15 }}>
              <div className="faint mono" style={{ fontSize: 10.5, marginBottom: 4 }}>HTTP VERB</div>
              <div className="mono" style={{ fontSize: 13.5, fontWeight: 700, color: "var(--ok)" }}>{intel.method}</div>
            </div>
            <div className="panel subtle" style={{ padding: 15 }}>
              <div className="faint mono" style={{ fontSize: 10.5, marginBottom: 4 }}>TESTED PAYLOAD / INDICATOR</div>
              <div className="mono" style={{ fontSize: 12, color: "var(--high)", wordBreak: "break-word" }}>
                {intel.payloadStr}
              </div>
            </div>
            <div className="panel subtle" style={{ padding: 15 }}>
              <div className="faint mono" style={{ fontSize: 10.5, marginBottom: 4 }}>REPLAY TARGET URL</div>
              <div className="mono" style={{ fontSize: 12, wordBreak: "break-all" }}>
                {intel.fullTargetUrl}
              </div>
            </div>
          </div>

          <div className="panel subtle">
            <div className="spread" style={{ marginBottom: 16 }}>
              <div>
                <h3 className="row" style={{ fontSize: 15, color: "var(--high)" }}>
                  <Icon name="terminal" size={16} /> Exploitation Evidence &amp; Replay Workbench
                </h3>
                <p className="muted" style={{ margin: "4px 0 0", fontSize: 13 }}>
                  Recorded scanner telemetry and ready-to-run HTTP, cURL, and Python reproduction templates.
                </p>
              </div>

              <div className="chips">
                {[
                  { id: "request", label: "HTTP Request" },
                  { id: "response", label: "Captured Evidence" },
                  { id: "replay", label: "cURL & Python PoC" },
                  { id: "screenshots", label: "Screenshots (3)" },
                ].map((fmt) => (
                  <button
                    type="button"
                    key={fmt.id}
                    className={"chip" + (pocFormat === fmt.id ? " active" : "")}
                    onClick={() => setPocFormat(fmt.id)}
                  >
                    {fmt.label}
                  </button>
                ))}
              </div>
            </div>

            {pocFormat === "request" && (
              <div className="workbench-frame">
                <div className="workbench-head">
                  <div className="row" style={{ gap: 8 }}>
                    <span className="pill info mono">{intel.method}</span>
                    <span className="mono muted" style={{ fontSize: 12 }}>{intel.fullTargetUrl}</span>
                  </div>
                  <CopyButton text={intel.rawHttpRequest} label="Copy Request" />
                </div>
                <pre className="workbench-body" style={{ color: "var(--accent2)" }}>{intel.rawHttpRequest}</pre>
              </div>
            )}

            {pocFormat === "response" && (
              <div className="workbench-frame">
                <div className="workbench-head">
                  <div className="row" style={{ gap: 8 }}>
                    <span className="pill ok mono">EVIDENCE</span>
                    <span className="muted" style={{ fontSize: 12 }}>Recorded telemetry ({f.tool || "orion"})</span>
                  </div>
                  <CopyButton text={intel.rawHttpResponse} label="Copy Evidence" />
                </div>
                <pre className="workbench-body" style={{ color: "var(--ok)" }}>{intel.rawHttpResponse}</pre>
              </div>
            )}

            {pocFormat === "replay" && (
              <div className="stack-md">
                <div className="workbench-frame">
                  <div className="workbench-head">
                    <div className="row" style={{ gap: 8 }}>
                      <span className="pill mono">BASH / CURL</span>
                      <span className="muted" style={{ fontSize: 12 }}>Tailored terminal verification command</span>
                    </div>
                    <CopyButton text={intel.curlCmd} label="Copy cURL" />
                  </div>
                  <pre className="workbench-body">{intel.curlCmd}</pre>
                </div>

                <div className="workbench-frame">
                  <div className="workbench-head">
                    <div className="row" style={{ gap: 8 }}>
                      <span className="pill purple mono">PYTHON 3</span>
                      <span className="muted" style={{ fontSize: 12 }}>Vulnerability-specific verification script</span>
                    </div>
                    <CopyButton text={intel.pythonPoC} label="Copy Script" />
                  </div>
                  <pre className="workbench-body">{intel.pythonPoC}</pre>
                </div>
              </div>
            )}

            {pocFormat === "screenshots" && (
              <div>
                <ErrorBox error={shotsErr} />
                {shotsLoading ? (
                  <div className="row" style={{ gap: 10, padding: 20 }}>
                    <Spinner inline />
                    <span className="muted" style={{ fontSize: 13 }}>
                      Capturing live target &amp; PoC verification screenshots...
                    </span>
                  </div>
                ) : Array.isArray(shots) && shots.length > 0 ? (
                  <div className="grid-3" style={{ gap: 14 }}>
                    {shots.map((shot) => (
                      <div key={shot.id} className="panel well" style={{ padding: 12, display: "flex", flexDirection: "column", gap: 8 }}>
                        <div className="spread">
                          <b style={{ fontSize: 12.5 }}>{shot.title}</b>
                          <button
                            type="button"
                            className="btn small ghost"
                            onClick={() => setZoomShot(shot)}
                            aria-label={`Inspect ${shot.title}`}
                          >
                            <Icon name="eye" size={13} /> Zoom
                          </button>
                        </div>
                        <button
                          type="button"
                          onClick={() => setZoomShot(shot)}
                          style={{
                            border: "1px solid var(--border2)",
                            borderRadius: 8,
                            overflow: "hidden",
                            padding: 0,
                            background: "#070B16",
                            cursor: "zoom-in",
                          }}
                        >
                          <img
                            src={shot.data_url}
                            alt={shot.title}
                            style={{ width: "100%", aspectRatio: "16/9", objectFit: "cover", display: "block" }}
                          />
                        </button>
                        <div className="muted" style={{ fontSize: 11.5, lineHeight: 1.4 }}>{shot.caption}</div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="muted" style={{ fontSize: 13 }}>No visual proof captures available for this finding.</div>
                )}
              </div>
            )}
          </div>

          {zoomShot && (
            <Floating title={zoomShot.title} size="wide" onClose={() => setZoomShot(null)}>
              <div className="stack-sm">
                <img
                  src={zoomShot.data_url}
                  alt={zoomShot.title}
                  style={{ width: "100%", borderRadius: 10, border: "1px solid var(--border2)" }}
                />
                <div className="spread">
                  <span className="muted" style={{ fontSize: 12.5 }}>{zoomShot.caption}</span>
                  <a href={zoomShot.data_url} download={`${zoomShot.id}.png`} className="btn small primary">
                    <Icon name="download" size={13} /> Download PNG
                  </a>
                </div>
              </div>
            </Floating>
          )}

          <div className="panel subtle">
            <h4 className="row" style={{ fontSize: 14, marginBottom: 12, color: "var(--accent2)" }}>
              <Icon name="check-circle" size={16} /> Operator Reproduction Protocol
            </h4>
            <ol style={{ margin: 0, paddingLeft: 20, display: "flex", flexDirection: "column", gap: 8 }}>
              {intel.reproSteps.map((st, idx) => (
                <li key={idx} className="muted" style={{ fontSize: 13, lineHeight: 1.55 }}>{st}</li>
              ))}
            </ol>
          </div>
        </div>
      )}

      {/* Tab 3: Remediation & Code */}
      {activeTab === "remediation" && (
        <div className="stack-md">
          <div className="panel subtle">
            <div className="spread" style={{ marginBottom: 10 }}>
              <div>
                <h3 className="row" style={{ fontSize: 15, marginBottom: 4, color: "var(--ok)" }}>
                  <Icon name="check-circle" size={16} /> Remediation Action Checklist
                </h3>
                <p className="muted" style={{ margin: 0, fontSize: 13 }}>
                  Target SLA: <b style={{ color: "var(--text)" }}>{intel.slaWindow}</b> • Standard: {intel.profile.asvsRef}
                </p>
              </div>
              <span className="pill ok tabular">{completedSteps} / {remediationLines.length} Done</span>
            </div>

            <div style={{ marginBottom: 14 }}>
              <Progress value={checkPct} status={checkPct === 100 ? "success" : ""} />
            </div>

            <div className="stack-sm">
              {remediationLines.map((line, i) => {
                const done = !!checklist[i];
                return (
                  <label key={i} className={"checklist-item" + (done ? " done" : "")}>
                    <input type="checkbox" checked={done} onChange={() => toggleCheck(i)} />
                    <span style={{ fontSize: 13.5, textDecoration: done ? "line-through" : "none" }}>{line}</span>
                  </label>
                );
              })}
            </div>
          </div>

          <div className="panel subtle">
            <h3 style={{ fontSize: 15, marginBottom: 14 }}>Vulnerable vs. Remediated Implementation</h3>
            <div className="code-diff-grid">
              <div className="workbench-frame" style={{ borderColor: "rgba(229, 72, 77, 0.36)" }}>
                <div className="workbench-head" style={{ background: "var(--critical-soft)" }}>
                  <b className="row" style={{ color: "var(--critical)", fontSize: 12.5 }}>
                    <Icon name="x-circle" size={14} /> Vulnerable Pattern
                  </b>
                  <span className="pill bad mono">UNSAFE</span>
                </div>
                <pre className="workbench-body">{intel.profile.vulnSnippet}</pre>
              </div>

              <div className="workbench-frame" style={{ borderColor: "rgba(61, 214, 140, 0.36)" }}>
                <div className="workbench-head" style={{ background: "var(--ok-soft)" }}>
                  <b className="row" style={{ color: "var(--ok)", fontSize: 12.5 }}>
                    <Icon name="check-circle" size={14} /> Recommended Remediation
                  </b>
                  <CopyButton text={intel.profile.safeSnippet} label="Copy Safe Code" />
                </div>
                <pre className="workbench-body">{intel.profile.safeSnippet}</pre>
              </div>
            </div>

            {intel.profile.configPatch && (
              <div className="workbench-frame" style={{ marginTop: 16 }}>
                <div className="workbench-head">
                  <b className="row" style={{ color: "var(--accent2)", fontSize: 12.5 }}>
                    <Icon name="server" size={14} /> Server / Gateway Hardening Rule
                  </b>
                  <CopyButton text={intel.profile.configPatch} label="Copy Config" />
                </div>
                <pre className="workbench-body">{intel.profile.configPatch}</pre>
              </div>
            )}

            <div className="panel well" style={{ marginTop: 16 }}>
              <b className="row" style={{ fontSize: 13, color: "var(--ok)", marginBottom: 6 }}>
                <Icon name="shield" size={14} /> Post-Fix Regression Verification Test
              </b>
              <div className="muted" style={{ fontSize: 13, lineHeight: 1.55 }}>{intel.profile.regressionTest}</div>
            </div>
          </div>
        </div>
      )}

      {/* Tab 4: Advisories, Compliance & Detection History */}
      {activeTab === "intel" && (
        <div className="stack-md">
          <div className="panel subtle">
            <h3 className="row" style={{ fontSize: 15, marginBottom: 16, color: "var(--accent2)" }}>
              <Icon name="book" size={16} /> Threat Advisories, CWE Analysis &amp; Compliance Mapping
            </h3>

            <div className="grid-3" style={{ marginBottom: 16 }}>
              <div className="panel well">
                <div className="faint mono" style={{ fontSize: 11 }}>CWE TAXONOMY &amp; MECHANISM</div>
                <b style={{ fontSize: 15, color: "var(--accent2)", display: "block", marginTop: 6 }}>{intel.profile.cweId}</b>
                <div style={{ fontSize: 13, fontWeight: 600, marginTop: 4 }}>{intel.profile.cweName}</div>
                <p className="muted" style={{ fontSize: 12.5, margin: "8px 0 0", lineHeight: 1.5 }}>
                  {intel.profile.cweSummary}
                </p>
              </div>

              <div className="panel well">
                <div className="faint mono" style={{ fontSize: 11 }}>OWASP TOP 10 (2021) &amp; ASVS</div>
                <b style={{ fontSize: 15, color: "var(--text)", display: "block", marginTop: 6 }}>{intel.profile.owaspCat}</b>
                <div className="mono" style={{ fontSize: 12, color: "var(--ok)", marginTop: 6 }}>{intel.profile.asvsRef}</div>
                <p className="muted" style={{ fontSize: 12.5, margin: "8px 0 0", lineHeight: 1.5 }}>
                  Recommended Engineering SLA: <b style={{ color: "var(--text)" }}>{intel.slaWindow}</b>
                </p>
              </div>

              <div className="panel well">
                <div className="faint mono" style={{ fontSize: 11 }}>GOVERNANCE &amp; COMPLIANCE</div>
                <div className="row" style={{ gap: 6, marginTop: 8, flexWrap: "wrap" }}>
                  <span className="pill info">PCI-DSS v4 6.2 / 11.3</span>
                  <span className="pill warn">ISO 27001 A.8.28</span>
                  <span className="pill ok">NIST SP 800-53 SI-2</span>
                  <span className="pill purple">SOC 2 CC7.1</span>
                </div>
                <p className="muted" style={{ fontSize: 12.5, margin: "10px 0 0", lineHeight: 1.5 }}>
                  Requires documented remediation evidence and regression verification before audit closure.
                </p>
              </div>
            </div>

            {f.nvd_intel && (
              <div className="panel well" style={{ marginBottom: 16 }}>
                <div className="spread" style={{ marginBottom: 8, flexWrap: "wrap", gap: 8 }}>
                  <div>
                    <div className="faint mono" style={{ fontSize: 11 }}>{f.nvd_intel.source || "NIST NVD v2.0"}</div>
                    <b style={{ fontSize: 15, color: "var(--accent2)" }}>
                      {f.nvd_intel.cve_id || f.nvd_intel.cwe_id || "Authoritative Threat Advisory"}
                    </b>
                  </div>
                  <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                    {f.nvd_intel.cvss_score != null && (
                      <span className="pill warn mono">CVSS {Number(f.nvd_intel.cvss_score).toFixed(1)}</span>
                    )}
                    <span className={"pill " + (f.nvd_intel.kev_listed ? "critical" : "ok")}>
                      {f.nvd_intel.kev_listed ? "CISA KEV: Actively Exploited" : "Not in CISA KEV"}
                    </span>
                    {f.nvd_intel.epss_score != null && (
                      <span className="pill info mono">EPSS {f.nvd_intel.epss_score}%</span>
                    )}
                  </div>
                </div>
                {f.nvd_intel.cvss_vector && (
                  <div className="mono faint" style={{ fontSize: 11.5, marginBottom: 8 }}>
                    Vector: <span style={{ color: "var(--text)" }}>{f.nvd_intel.cvss_vector}</span>
                  </div>
                )}
                {f.nvd_intel.description && (
                  <p className="body-secondary" style={{ fontSize: 12.5, margin: "0 0 10px", lineHeight: 1.5 }}>
                    {f.nvd_intel.description}
                  </p>
                )}
                <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                  {f.nvd_intel.nvd_url && (
                    <a href={f.nvd_intel.nvd_url} target="_blank" rel="noreferrer" className="btn small">
                      <Icon name="external" size={12} /> View in NIST NVD
                    </a>
                  )}
                  {(f.nvd_intel.references || []).slice(0, 3).map((ref, idx) => (
                    <a key={idx} href={ref.url} target="_blank" rel="noreferrer" className="btn small ghost">
                      <Icon name="external" size={12} /> {ref.url.replace(/^https?:\/\//, "").split("/")[0]}
                    </a>
                  ))}
                </div>
              </div>
            )}

            <div className="faint mono" style={{ fontSize: 11, marginBottom: 8 }}>EXTERNAL AUTHORITATIVE SPECIFICATIONS</div>
            <div className="ref-links-grid">
              <a
                href={`https://cwe.mitre.org/data/definitions/${intel.profile.cweId.replace(/[^0-9]/g, "") || "200"}.html`}
                target="_blank"
                rel="noreferrer"
                className="ref-link-card"
              >
                <div>
                  <b style={{ fontSize: 13, display: "block" }}>MITRE {intel.profile.cweId}</b>
                  <span className="muted" style={{ fontSize: 11.5 }}>Weakness enumeration specification</span>
                </div>
                <Icon name="external" size={14} className="muted" />
              </a>

              <a
                href="https://owasp.org/www-project-top-ten/"
                target="_blank"
                rel="noreferrer"
                className="ref-link-card"
              >
                <div>
                  <b style={{ fontSize: 13, display: "block" }}>OWASP Top 10 (2021)</b>
                  <span className="muted" style={{ fontSize: 11.5 }}>{intel.profile.owaspCat}</span>
                </div>
                <Icon name="external" size={14} className="muted" />
              </a>

              <a
                href="https://cheatsheetseries.owasp.org/"
                target="_blank"
                rel="noreferrer"
                className="ref-link-card"
              >
                <div>
                  <b style={{ fontSize: 13, display: "block" }}>OWASP Cheat Sheets</b>
                  <span className="muted" style={{ fontSize: 11.5 }}>Secure coding defense blueprints</span>
                </div>
                <Icon name="external" size={14} className="muted" />
              </a>
            </div>
          </div>

          {Array.isArray(f.seen_in) && f.seen_in.length > 0 && (
            <div className="panel subtle">
              <h4 className="row" style={{ fontSize: 14, marginBottom: 12 }}>
                <Icon name="clock" size={15} style={{ color: "var(--muted)" }} /> Detection Sightings Timeline ({f.seen_in.length})
              </h4>
              <div className="table-wrap">
                <table className="t">
                  <thead>
                    <tr><th>Scan ID</th><th>Assessed Target</th><th>Observed</th></tr>
                  </thead>
                  <tbody>
                    {f.seen_in.map((s, idx) => (
                      <tr key={idx}>
                        <td className="mono">{s.scan_id}</td>
                        <td className="mono">{s.target}</td>
                        <td className="muted tabular">{fmtDate(s.finished_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Triage Lifecycle Bar */}
      {can("findings:triage") && (
        <div className="panel subtle">
          <div className="spread" style={{ marginBottom: 8 }}>
            <span style={{ fontSize: 14, fontWeight: 600 }}>Triage &amp; Status Management</span>
            <StatusPill status={f.status} />
          </div>
          <input
            className="input"
            placeholder="Add justification note (required when accepting risk or marking false positive)"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            style={{ marginBottom: 12 }}
            aria-label="Status note"
          />
          <div className="row">
            {f.status !== "open" && <button type="button" className="btn small" disabled={busy} onClick={() => setStatus("open")}>Reopen</button>}
            {f.status !== "solved" && <button type="button" className="btn small primary" disabled={busy} onClick={() => setStatus("solved")}>Mark Solved</button>}
            {f.status !== "accepted" && <button type="button" className="btn small" disabled={busy} onClick={() => setStatus("accepted")}>Accept Risk</button>}
            {f.status !== "false_positive" && <button type="button" className="btn small" disabled={busy} onClick={() => setStatus("false_positive")}>False Positive</button>}
          </div>
        </div>
      )}
    </div>
  );
}
