import { useEffect, useMemo, useRef, useState } from "react";
import { Icon } from "../icons.jsx";
import { Empty, SevPill } from "../ui.jsx";

const SEV_COLOR = {
  critical: "#E5484D",
  high: "#F97316",
  medium: "#EAB308",
  low: "#5FA8FF",
  info: "#38BDF8",
};

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const STAGE_COLOR = (stepNum, totalSteps, sevColor) => {
  if (stepNum === 1) return "#5FA8FF";
  if (stepNum === totalSteps) return "#E5484D";
  if (stepNum === 2) return sevColor || "#F97316";
  return "#A855F7";
};

function shortText(str, max = 28) {
  const s = String(str || "");
  return s.length > max ? s.slice(0, max - 1) + "…" : s;
}

function cleanPlainSummary(str, max = 155) {
  const raw = String(str || "")
    .replace(/#{1,6}\s*/g, "")
    .replace(/\*\*([^*]+)\*\*/g, "$1")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/\s+/g, " ")
    .trim();
  return shortText(raw, max);
}

/** Splits long node titles into up to `maxLines` readable lines inside SVG cards. */
function wrapLines(text, maxPerLine = 22, maxLines = 2) {
  const words = String(text || "").split(/\s+/).filter(Boolean);
  const lines = [];
  let current = "";
  for (let idx = 0; idx < words.length; idx++) {
    const w = words[idx];
    if (!current) {
      current = w.slice(0, maxPerLine);
    } else if ((current + " " + w).length <= maxPerLine) {
      current += " " + w;
    } else {
      lines.push(current);
      current = w.slice(0, maxPerLine);
      if (lines.length === maxLines - 1) {
        const rem = words.slice(idx).join(" ");
        lines.push(rem.length > maxPerLine ? rem.slice(0, maxPerLine - 1) + "…" : rem);
        return lines;
      }
    }
  }
  if (current) lines.push(current);
  return lines.slice(0, maxLines);
}

/** Match orphaned UUID steps from historical scans against real scan findings. */
function resolveStepFallback(stepVal, chainTitle, findings, usedTitles) {
  const raw = String(stepVal || "");
  if (!UUID_RE.test(raw)) return null;

  const chLow = String(chainTitle || "").toLowerCase();
  const keywords = [];
  if (chLow.includes("sql")) keywords.push("sql", "jwt");
  if (chLow.includes("xss") || chLow.includes("session")) keywords.push("xss", "content-security-policy", "csp", "jwt");
  if (chLow.includes("idor") || chLow.includes("harvesting")) keywords.push("idor", "exposed", "disclosure", "/ftp");
  if (chLow.includes("cors") || chLow.includes("secret")) keywords.push("cors", "secret", "key", "jwt");

  let match = findings.find(
    (f) => !usedTitles.has(f.title) && keywords.some((kw) => (f.title || "").toLowerCase().includes(kw))
  );
  if (!match) {
    match = findings.find((f) => !usedTitles.has(f.title) && (f.severity === "critical" || f.severity === "high"))
      || findings.find((f) => !usedTitles.has(f.title));
  }
  if (match) usedTitles.add(match.title);
  return match || null;
}

function classifyFinding(f) {
  const txt = `${f?.title || ""} ${f?.service || ""} ${f?.description || ""} ${f?.cve || f?.cve_id || ""}`.toLowerCase();
  if (/sql injection|sqli|union select|sqlite|mysql|postgres/.test(txt)) return "sqli";
  if (/rce|command injection|ssrf|xxe|deserialization|arbitrary file upload|remote code/.test(txt)) return "rce_ssrf";
  if (/jwt|algorithm confusion|bearer|jwk|none alg|token forgery/.test(txt)) return "jwt";
  if (/\.env|backup|\.sql|jwt\.pub|encryptionkey|secret|credential|api key|private key|source map|\.git/.test(txt)) return "secret_backup";
  if (/xss|cross-site scripting|bypasssecuritytrust|dom injection|script injection/.test(txt)) return "xss";
  if (/cors|access-control-allow-origin|cross-origin/.test(txt)) return "cors";
  if (/idor|broken access|mass assignment|privilege|bfla|bola|unauthorized/.test(txt)) return "access_control";
  if (/content-security-policy|x-frame-options|strict-transport-security|hsts|referrer-policy|x-content-type/.test(txt)) return "headers";
  if (/telnet|redis|ssh|ftp|rdp|smb|open port|unauthenticated service/.test(txt)) return "network_service";
  if (/graphql|swagger|openapi|actuator|metrics|directory|disclosure/.test(txt)) return "recon_exposure";
  if (/password|brute|login|auth|otp|session|cookie/.test(txt)) return "auth";
  return "general";
}

/** Build a 4-stage convergent multi-hop causal DAG from backend AI graph or client findings. */
function buildCausalDag({ scan, sortedFindings, cleanHost, targetLabel, sevFilter }) {
  const sevRank = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  const rawGraph = scan?.attack_graph;

  let footholds = [];
  let pivots = [];
  let impacts = [];
  let rawEdges = [];

  const backendHasRichDag =
    rawGraph &&
    Array.isArray(rawGraph.nodes) &&
    Array.isArray(rawGraph.edges) &&
    rawGraph.nodes.length >= 4 &&
    rawGraph.nodes.some((n) => n.stage === "pivot" || n.type === "predicted") &&
    rawGraph.nodes.some((n) => n.stage === "impact" || n.type === "root");

  if (backendHasRichDag) {
    const nodeById = new Map(rawGraph.nodes.map((n) => [n.id, n]));
    const nonEntryNodes = rawGraph.nodes.filter((n) => n.stage !== "entry" && n.type !== "entry");
    nonEntryNodes.forEach((n) => {
      const stage =
        n.stage ||
        (n.type === "predicted" ? "pivot" : n.type === "root" ? "impact" : "foothold");
      const normalized = {
        id: n.id,
        stage,
        title: n.label,
        severity: (n.severity || "high").toLowerCase(),
        desc: n.desc || `AI-synthesized ${stage} node on ${cleanHost}.`,
        mitigation: "Remediate upstream vulnerabilities to break this causal link.",
      };
      if (stage === "foothold") footholds.push(normalized);
      else if (stage === "pivot") pivots.push(normalized);
      else if (stage === "impact") impacts.push(normalized);
    });

    const entryIds = new Set(rawGraph.nodes.filter((n) => n.stage === "entry" || n.type === "entry").map((n) => n.id));
    rawEdges = rawGraph.edges
      .filter((e) => !entryIds.has(e.source) && nodeById.has(e.source) && nodeById.has(e.target))
      .map((e, idx) => ({
        id: e.id || `be-${idx}`,
        source: e.source,
        target: e.target,
        label: e.label || "Chains into",
        animated: Boolean(e.animated),
      }));
  }

  // Synthesize rich convergent multi-hop DAG client-side for historical or flat graphs
  if (footholds.length === 0 || (pivots.length === 0 && footholds.length >= 2)) {
    footholds = [];
    pivots = [];
    impacts = [];
    rawEdges = [];

    const dedup = [];
    const seenT = new Set();
    for (const f of sortedFindings) {
      const k = (f.title || "").toLowerCase().trim();
      if (!k || seenT.has(k)) continue;
      seenT.add(k);
      dedup.push(f);
      if (dedup.length >= 7) break;
    }

    const byCat = {};
    dedup.forEach((f, idx) => {
      const cat = classifyFinding(f);
      const id = `fh_${idx + 1}`;
      byCat[cat] = byCat[cat] || [];
      byCat[cat].push(id);
      footholds.push({
        id,
        stage: "foothold",
        title: f.title,
        severity: (f.severity || "medium").toLowerCase(),
        desc: f.description || `${(f.severity || "medium").toUpperCase()} vulnerability discovered on ${f.asset || cleanHost}.`,
        mitigation: f.remediation || "Patch this vector to cut downstream pivot chains.",
      });
    });

    const impactMap = new Map();
    const ensureImpact = (key, title, severity, desc) => {
      if (!impactMap.has(key)) {
        const node = {
          id: `imp_${key}`,
          stage: "impact",
          title,
          severity,
          desc,
          mitigation: "Resolve all upstream footholds and combined pivot links feeding this crown jewel.",
        };
        impactMap.set(key, node);
        impacts.push(node);
      }
      return `imp_${key}`;
    };

    const usedFh = new Set();
    const addEdge = (source, target, label, animated = true) => {
      if (!rawEdges.some((e) => e.source === source && e.target === target)) {
        rawEdges.push({ id: `ce_${rawEdges.length}`, source, target, label, animated });
      }
    };

    const addPivot = (id, title, severity, desc, srcs, dstImpacts) => {
      pivots.push({
        id,
        stage: "pivot",
        title,
        severity,
        desc,
        mitigation: "Remediate either prerequisite foothold cleanly to break multi-vuln convergence.",
      });
      srcs.forEach(([sId, lbl, anim]) => {
        usedFh.add(sId);
        addEdge(sId, id, lbl, anim);
      });
      dstImpacts.forEach(([key, iTitle, eLbl, iSev, iDesc, anim]) => {
        const impId = ensureImpact(key, iTitle, iSev, iDesc);
        addEdge(id, impId, eLbl, anim);
      });
    };

    const secrets = [...(byCat.secret_backup || []), ...(byCat.recon_exposure || [])];
    const authPriv = [...(byCat.jwt || []), ...(byCat.auth || []), ...(byCat.access_control || [])];
    if (secrets.length && authPriv.length) {
      addPivot(
        "pv_admin_forge",
        "Forged Admin Session & Privilege Pivot",
        "critical",
        "Combines exposed signing keys or sensitive artifacts with weak auth/ACL validation to mint admin credentials.",
        [[secrets[0], "Leaks key / secret", true], [authPriv[0], "Bypasses token / ACL", true]],
        [
          ["data_theft", "Database & PII Data Theft", "Extracts private records", "critical", "Unauthorized bulk export of customer PII and sensitive database tables.", true],
          ["acct_takeover", "Admin Account Takeover", "Assumes admin session", "critical", "Full administrative control over tenant accounts and settings.", true],
        ]
      );
    } else if (authPriv.length >= 2) {
      addPivot(
        "pv_priv_esc",
        "Authenticated Privilege Escalation",
        "critical",
        "Chains multiple authorization and session weaknesses into full administrative elevation.",
        [[authPriv[0], "Gains foothold token", true], [authPriv[1], "Escalates role / IDOR", true]],
        [
          ["acct_takeover", "Admin Account Takeover", "Seizes admin panel", "critical", "Takeover of privileged accounts across the platform.", true],
          ["data_theft", "Database & PII Data Theft", "Reads protected APIs", "high", "Extraction of cross-tenant private user records.", true],
        ]
      );
    }

    const xssNodes = byCat.xss || [];
    const browserWeak = [...(byCat.cors || []), ...(byCat.headers || [])];
    if (xssNodes.length && browserWeak.length) {
      addPivot(
        "pv_xss_hijack",
        "Cross-Origin Admin Session Hijack",
        "high",
        "Pairs client-side JavaScript injection with weakened origin/CSP protections to steal bearer tokens.",
        [[xssNodes[0], "Executes JS payload", true], [browserWeak[0], "Drops origin guard", true]],
        [["acct_takeover", "Admin Account Takeover", "Steals active token", "critical", "Compromises logged-in user and administrator sessions.", true]]
      );
    }

    const serverVec = [...(byCat.sqli || []), ...(byCat.rce_ssrf || []), ...(byCat.network_service || [])];
    if (serverVec.length) {
      const srcs = [[serverVec[0], "Breaks backend boundary", true]];
      if (serverVec.length >= 2) srcs.push([serverVec[1], "Pivots to host shell", true]);
      else if (secrets[0] && !usedFh.has(secrets[0])) srcs.push([secrets[0], "Supplies DB/OS creds", true]);
      else if (authPriv[0] && !usedFh.has(authPriv[0])) srcs.push([authPriv[0], "Unlocks admin API", true]);

      const impList = [["root_access", "Full Server & Root Access", "Executes OS commands", "critical", "Direct backend execution, lateral movement, or full host/container compromise.", true]];
      if ((byCat.sqli || []).length || serverVec.length >= 2) {
        impList.push(["data_theft", "Database & PII Data Theft", "Dumps SQL schemas", "critical", "Extracts password hashes, secrets, and customer database records.", true]);
      }
      addPivot(
        "pv_backend_shell",
        "Backend Credential & Shell Pivot",
        "critical",
        "Escalates SQL/RCE injection or exposed services directly into database dumps and server shell execution.",
        srcs,
        impList
      );
    }

    const remHeaders = (byCat.headers || []).filter((id) => !usedFh.has(id));
    if (remHeaders.length >= 2) {
      addPivot(
        "pv_client_policy",
        "Client Framing & Script Abuse",
        "medium",
        "Combines missing browser framing and Content-Security-Policy guards to enable script & credential capture.",
        [[remHeaders[0], "Allows injection / framing", true], [remHeaders[1], "Weakens transport guard", false]],
        [["acct_takeover", "Admin Account Takeover", "Captures session creds", "high", "Facilitates session theft and UI-redressing attacks.", true]]
      );
    }

    // Connect remaining unlinked footholds directly into appropriate impacts or combined pivot
    footholds.forEach((fh) => {
      if (usedFh.has(fh.id)) return;
      const cat = classifyFinding(sortedFindings.find((f) => f.title === fh.title) || fh);
      if (cat === "sqli" || cat === "secret_backup" || cat === "recon_exposure") {
        const imp = ensureImpact("data_theft", "Database & PII Data Theft", "critical", "Unauthorized access to confidential records, keys, or backend storage.");
        addEdge(fh.id, imp, "Exposes sensitive data", (sevRank[fh.severity] || 0) >= 2);
      } else if (cat === "rce_ssrf" || cat === "network_service") {
        const imp = ensureImpact("root_access", "Full Server & Root Access", "critical", "Compromise of compute host, internal services, or shell runtime.");
        addEdge(fh.id, imp, "Reaches host shell", true);
      } else {
        const imp = ensureImpact("acct_takeover", "Admin Account Takeover", "high", "Session hijacking or broken authorization across target identities.");
        addEdge(fh.id, imp, "Weakens trust boundary", (sevRank[fh.severity] || 0) >= 2);
      }
    });

    if (pivots.length === 0 && footholds.length >= 2) {
      addPivot(
        "pv_combined",
        "Combined Multi-Vector Escalation",
        footholds[0].severity,
        "Chains multiple weak configurations into an expanded exploitation path.",
        [[footholds[0].id, "Opens primary vector", true], [footholds[1].id, "Amplifies exposure", true]],
        [["data_theft", "Database & PII Data Theft", "Accesses crown jewels", "high", "Exposes protected data and administrative workflows.", true]]
      );
    }
  }

  // Filter footholds cleanly by severity filter if requested, keeping downstream chains intact
  let activeFootholds = footholds;
  if (sevFilter && sevFilter !== "all") {
    const filtered = footholds.filter((f) => f.severity === sevFilter);
    if (filtered.length > 0) activeFootholds = filtered;
  }
  const activeFhIds = new Set(activeFootholds.map((f) => f.id));

  // Keep pivots reached by at least 1 active foothold (or all pivots if backend didn't specify foothold link)
  let activePivots = pivots.filter((p) => rawEdges.some((e) => e.target === p.id && activeFhIds.has(e.source)));
  if (activePivots.length === 0 && sevFilter === "all") activePivots = pivots;
  const activePivotIds = new Set(activePivots.map((p) => p.id));

  const visibleEdges = rawEdges.filter((e) => {
    const validSrc = activeFhIds.has(e.source) || activePivotIds.has(e.source);
    const validDst = activePivotIds.has(e.target) || impacts.some((imp) => imp.id === e.target);
    return validSrc && validDst;
  });

  const activeImpacts = impacts.filter((imp) => visibleEdges.some((e) => e.target === imp.id));
  const finalImpacts = activeImpacts.length > 0 ? activeImpacts : impacts.slice(0, 2);

  // Inbound count per node so UI can spotlight Convergent Multi-Vuln Pivots!
  const inboundCount = {};
  visibleEdges.forEach((e) => {
    inboundCount[e.target] = (inboundCount[e.target] || 0) + 1;
  });

  return {
    footholds: activeFootholds,
    pivots: activePivots,
    impacts: finalImpacts,
    edges: visibleEdges,
    inboundCount,
  };
}

/** Interactive Cyber Attack Topology (Metro-Rail AI Chain Map, Swimlanes & Branching Tree). */
export function AttackGraphView({ scan, findings }) {
  const targetLabel = scan?.target || "Target Surface";
  const cleanHost = useMemo(() => {
    try {
      const u = new URL(targetLabel.includes("://") ? targetLabel : `https://${targetLabel}`);
      return u.host + (u.port ? "" : targetLabel.startsWith("https://") ? ":443" : targetLabel.startsWith("http://") ? ":80" : "");
    } catch {
      return targetLabel.replace(/^https?:\/\//, "").replace(/\/#?$/, "");
    }
  }, [targetLabel]);

  const sortedFindings = useMemo(() => {
    const safeFindings = Array.isArray(findings) ? findings : [];
    const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    return [...safeFindings].sort((a, b) => (order[(a.severity || "info").toLowerCase()] ?? 9) - (order[(b.severity || "info").toLowerCase()] ?? 9));
  }, [findings]);

  const attackPaths = useMemo(() => {
    const safeFindings = Array.isArray(findings) ? findings : [];
    const findingById = new Map(safeFindings.map((f) => [f.id, f]));
    const chains = Array.isArray(scan?.attack_chains) ? scan.attack_chains : [];
    const paths = [];

    chains.forEach((ch, idx) => {
      if (ch && Array.isArray(ch.steps) && ch.steps.length > 0) {
        const chainTitle = ch.chain_name || ch.title || `Attack Chain ${idx + 1}`;
        const chainSev = (ch.combined_severity || ch.severity || "high").toLowerCase();
        const usedTitles = new Set();

        const resolvedSteps = ch.steps.slice(0, 4).map((st, sIdx) => {
          const isObj = st && typeof st === "object";
          const stStr = isObj ? "" : String(st);
          const matched = isObj
            ? null
            : findingById.get(stStr)
              || safeFindings.find((f) => f.title === stStr)
              || resolveStepFallback(stStr, chainTitle, safeFindings, usedTitles);

          const phaseList = ["Entrypoint", "Exploitation", "Lateral Pivot", "Privilege Escalation"];
          const rawTitle = isObj
            ? (st.title || st.node || "Correlated Vector")
            : matched
              ? matched.title
              : (UUID_RE.test(stStr) ? "Exploit Stage Vector" : stStr);

          const rawDesc = isObj
            ? (st.description || st.detail || "Correlated attack vector step.")
            : matched
              ? `${(matched.severity || "medium").toUpperCase()} • ${matched.cve || matched.cve_id || "OWASP"} • ${matched.asset || targetLabel}`
              : (ch.narrative || "Verified attack surface escalation step.");

          return {
            stepNum: sIdx + 1,
            phase: (isObj && st.phase) || phaseList[Math.min(phaseList.length - 1, sIdx)],
            title: rawTitle,
            severity: (matched?.severity || chainSev || "high").toLowerCase(),
            desc: rawDesc,
          };
        });

        if (!resolvedSteps.some((s) => s.phase === "Crown Jewels")) {
          resolvedSteps.push({
            stepNum: resolvedSteps.length + 1,
            phase: "Crown Jewels",
            title: chainSev === "critical" ? "Full System & Database Compromise" : "Sensitive Data & Session Exposure",
            severity: chainSev,
            desc: ch.narrative || "Multi-stage exploitation achieves unauthorized administrative or database impact.",
          });
        }

        paths.push({
          id: `chain-${idx}`,
          title: chainTitle,
          shortTitle: shortText(chainTitle, 30),
          severity: chainSev,
          attackerProfile: ch.attacker_profile || "Remote Unauthenticated Adversary",
          estimatedTime: ch.estimated_time || "Automated",
          steps: resolvedSteps,
          mitigation: ch.narrative || ch.mitigation || "Remediate the primary exploitation node and enforce defense-in-depth access controls.",
          cia: ch.cia || (chainSev === "critical" ? { c: "High", i: "High", a: "High" } : { c: "High", i: "High", a: "Low" }),
        });
      }
    });

    if (paths.length > 0) return paths;

    const sqliFinding = safeFindings.find((f) => /sql|sqli/i.test(f.title || ""));
    if (sqliFinding) {
      paths.push({
        id: "path-sqli",
        title: "Path 1: SQL Injection to Database & Auth Compromise",
        shortTitle: "1. SQL Injection Breach",
        severity: "critical",
        attackerProfile: "Remote Exploiter",
        estimatedTime: "Under 5 minutes",
        steps: [
          { stepNum: 1, phase: "Discovery", title: `Surface: ${cleanHost}`, severity: "info", desc: "Identify dynamic REST/query parameters built from unsanitized inputs." },
          { stepNum: 2, phase: "Exploitation", title: sqliFinding.title, severity: "critical", desc: "Inject boolean or syntax-breaking SQL payload to bypass authentication or dump schema." },
          { stepNum: 3, phase: "Lateral Pivot", title: "Token & Hash Extraction", severity: "high", desc: "Harvest administrative JWT claims and stored database credential hashes." },
          { stepNum: 4, phase: "Crown Jewels", title: "Full Database Exfiltration", severity: "critical", desc: "Read or alter arbitrary application records across the database." },
        ],
        mitigation: "Replace concatenated SQL queries with parameterized statements or ORM bindings everywhere.",
        cia: { c: "High", i: "High", a: "High" },
      });
    }

    const idorFinding = safeFindings.find((f) => /idor|access control/i.test(f.title || ""));
    if (idorFinding) {
      paths.push({
        id: "path-idor",
        title: "Path 2: Broken Object Authorization (IDOR) Harvesting",
        shortTitle: "2. IDOR Data Exposure",
        severity: "high",
        attackerProfile: "Authenticated or Anonymous Enumerator",
        estimatedTime: "Under 10 minutes",
        steps: [
          { stepNum: 1, phase: "Discovery", title: "REST ID Enumeration", severity: "info", desc: "Locate numeric REST endpoints lacking tenant ownership verification." },
          { stepNum: 2, phase: "Exploitation", title: idorFinding.title, severity: "high", desc: "Mutate sequential object identifiers across user/basket/feedback routes." },
          { stepNum: 3, phase: "Lateral Pivot", title: "PII & Session Correlation", severity: "high", desc: "Aggregate leaked emails, baskets, and account attributes across users." },
          { stepNum: 4, phase: "Crown Jewels", title: "Cross-Tenant PII Leak", severity: "critical", desc: "Unauthorized bulk harvesting of sensitive user records." },
        ],
        mitigation: "Enforce strict server-side ownership checks and replace sequential IDs with random UUIDv4 identifiers.",
        cia: { c: "High", i: "Medium", a: "Low" },
      });
    }

    const secretFinding = safeFindings.find((f) => /\.env|secret|token|backup|key|\.kdbx|null byte|exposed/i.test(f.title || ""));
    if (secretFinding) {
      paths.push({
        id: "path-env",
        title: "Path 3: Exposed Artifact & Credential Compromise",
        shortTitle: "3. Backup & Key Exposure",
        severity: secretFinding.severity || "high",
        attackerProfile: "External Unauthenticated Actor",
        estimatedTime: "Under 5 minutes",
        steps: [
          { stepNum: 1, phase: "Discovery", title: `Public Perimeter: ${cleanHost}`, severity: "info", desc: "Enumerate open directory listings, backups, and misconfigured routes." },
          { stepNum: 2, phase: "Exploitation", title: secretFinding.title, severity: secretFinding.severity || "high", desc: "Retrieve exposed backup archive, database vault, or signing key." },
          { stepNum: 3, phase: "Lateral Pivot", title: "Credential & Key Reuse", severity: "high", desc: "Decrypt stored secrets or forge valid authentication sessions." },
          { stepNum: 4, phase: "Crown Jewels", title: "Privileged Data Access", severity: "critical", desc: "Unauthorized read access to internal infrastructure and databases." },
        ],
        mitigation: "Remove sensitive files from web roots, disable directory listing, and rotate any exposed credentials.",
        cia: { c: "High", i: "High", a: "Medium" },
      });
    }

    if (paths.length === 0 && safeFindings.length > 0) {
      const primary = safeFindings.find((f) => f.severity === "critical" || f.severity === "high") || safeFindings[0];
      paths.push({
        id: "path-net",
        title: `Path 1: ${primary.title} Exposure Chain`,
        shortTitle: "1. Perimeter Exposure",
        severity: (primary.severity || "high").toLowerCase(),
        attackerProfile: "Network / Web Adversary",
        estimatedTime: "10 to 25 minutes",
        steps: [
          { stepNum: 1, phase: "Discovery", title: `${primary.asset || cleanHost}`, severity: "info", desc: `Surface probe detected exposed endpoint${primary.port ? ` on port ${primary.port}` : ""}.` },
          { stepNum: 2, phase: "Exploitation", title: primary.title, severity: (primary.severity || "high").toLowerCase(), desc: primary.description || "Exploit permissive exposure without access enforcement." },
          { stepNum: 3, phase: "Lateral Pivot", title: "Trust Boundary Pivot", severity: "medium", desc: "Leverage leaked metadata or headers to target secondary controls." },
          { stepNum: 4, phase: "Crown Jewels", title: "Service Compromise", severity: "high", desc: "Unauthorized read or manipulation of application state." },
        ],
        mitigation: primary.remediation || "Enforce strict access controls and server hardening baselines.",
        cia: { c: "High", i: "Medium", a: "Low" },
      });
    }

    return paths;
  }, [scan?.attack_chains, findings, targetLabel, cleanHost]);

  const treeGraph = useMemo(() => {
    const topVulns = sortedFindings.slice(0, 6);
    const hasCrit = topVulns.some((v) => v.severity === "critical");
    const hasHigh = topVulns.some((v) => v.severity === "high");

    const crownNodes = [
      { id: "crown-db", label: "Crown Jewel: Database & PII Exfiltration", severity: hasCrit ? "critical" : "high" },
      { id: "crown-admin", label: "Crown Jewel: Admin Session Hijack", severity: hasCrit || hasHigh ? "critical" : "medium" },
    ];

    return {
      root: { id: "tree-target", label: cleanHost, severity: "info" },
      vulns: topVulns,
      crowns: crownNodes,
    };
  }, [sortedFindings, cleanHost]);

  const [selectedPathId, setSelectedPathId] = useState("all");
  const [viewMode, setViewMode] = useState("metro"); // metro | lanes | tree
  const [selectedStep, setSelectedStep] = useState(null);
  const [hoveredStep, setHoveredStep] = useState(null);
  const [graphZoom, setGraphZoom] = useState(1);
  const [sevFilter, setSevFilter] = useState("all"); // all | critical | high | medium
  const [nodeOffsets, setNodeOffsets] = useState({});
  const [draggingId, setDraggingId] = useState(null);
  const svgRef = useRef(null);
  const dragRef = useRef(null);
  const suppressClickRef = useRef(false);

  useEffect(() => {
    setSelectedPathId("all");
    setSelectedStep(null);
    setHoveredStep(null);
    setGraphZoom(1);
    setSevFilter("all");
    setNodeOffsets({});
    setDraggingId(null);
  }, [scan?.id]);

  // Clear pinned selection when user clicks anywhere outside nodes/inspectors or presses Escape
  useEffect(() => {
    if (!selectedStep) return undefined;
    const onPointerDown = (e) => {
      const el = e.target;
      if (
        el?.closest?.(
          ".attack-node-hit, .map-hover-card, .attack-step-inspector, .attack-step-card, .map-legend-pill, .map-zoom-dock"
        )
      ) {
        return;
      }
      setSelectedStep(null);
    };
    const onKeyDown = (e) => {
      if (e.key === "Escape") {
        setSelectedStep(null);
        setHoveredStep(null);
      }
    };
    document.addEventListener("pointerdown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [selectedStep]);

  const toggleSelectStep = (data) => {
    if (suppressClickRef.current) {
      suppressClickRef.current = false;
      return;
    }
    setSelectedStep((prev) => (prev?.nodeId && prev.nodeId === data.nodeId ? null : data));
  };

  // Compact multi-row, widely spaced 4-stage AI Convergent Causal DAG
  const causalDag = useMemo(
    () => buildCausalDag({ scan, sortedFindings, cleanHost, targetLabel, sevFilter }),
    [scan, sortedFindings, cleanHost, targetLabel, sevFilter]
  );

  const dagLayout = useMemo(() => {
    const W = 1480;
    const fh = causalDag.footholds;
    const pv = causalDag.pivots;
    const im = causalDag.impacts;

    // Organize Stage 2 footholds into MULTIPLE horizontal rows & 2 staggered sub-columns (never 1 tall stacked column)
    const fhRows = Math.max(1, Math.ceil(fh.length / 2));
    const rowPitch = 128; // Huge vertical spacing for 38px-tall compact boxes -> 90px pure empty air vertically!
    const topSafe = 120;  // Clear headroom for Top-Right Floating Hover Detail Card
    const pvPitch = 148;
    const imPitch = 136;

    const spanFh = Math.max(2, fhRows) * rowPitch;
    const spanPv = Math.max(1, pv.length) * pvPitch;
    const spanIm = Math.max(1, im.length) * imPitch;
    const H = Math.max(600, topSafe + 70 + Math.max(spanFh, spanPv, spanIm + 90));
    const centerY = Math.max(270, (H + topSafe * 0.45) / 2);

    const pos = new Map();
    const withOffset = (id, baseX, baseY, w, h, extra = {}) => {
      const off = nodeOffsets[id];
      const nx = off ? Math.max(58, Math.min(W - 58, baseX + off.dx)) : baseX;
      const ny = off ? Math.max(52, Math.min(H - 30, baseY + off.dy)) : baseY;
      pos.set(id, { ...extra, id, x: nx, y: ny, baseX, baseY, w, h });
    };

    // Stage 1 perimeter nodes included in pos so they drag freely with all connecting wires!
    withOffset("internet", 82, centerY, 96, 34);
    withOffset("firewall", 226, centerY, 96, 34);
    withOffset("target_app", 374, centerY, 104, 36);

    // Multi-row staggered 2-column grid for Stage 2 Footholds
    const gridTotalH = (fhRows - 1) * rowPitch;
    const gridStartY = centerY - gridTotalH / 2;
    fh.forEach((item, idx) => {
      const col = idx % 2;
      const row = Math.floor(idx / 2);
      const x = col === 0 ? 550 : 770;
      const rowStaggerY = col === 1 ? 26 : 0;
      const y = Math.max(topSafe + 34, gridStartY + row * rowPitch + rowStaggerY);
      withOffset(item.id, x, y, 148, 38, item);
    });

    // Stage 3 Pivots spaced vertically along center track
    const pvSpan = (Math.max(1, pv.length) - 1) * pvPitch;
    const pvStartY = Math.max(topSafe + 56, centerY - pvSpan / 2);
    pv.forEach((item, idx) => {
      withOffset(item.id, 1035, pvStartY + idx * pvPitch, 156, 42, item);
    });

    // Stage 4 Distinct Crown Jewel Impacts
    const imSpan = (Math.max(1, im.length) - 1) * imPitch;
    const imStartY = Math.max(242, centerY - imSpan / 2 + 24);
    im.forEach((item, idx) => {
      withOffset(item.id, 1305, imStartY + idx * imPitch, 150, 40, item);
    });

    const outCounts = {};
    const inCounts = {};
    causalDag.edges.forEach((e) => {
      outCounts[e.source] = (outCounts[e.source] || 0) + 1;
      inCounts[e.target] = (inCounts[e.target] || 0) + 1;
    });
    const outIdx = {};
    const inIdx = {};

    const routedEdges = causalDag.edges
      .map((e, idx) => {
        const s = pos.get(e.source);
        const t = pos.get(e.target);
        if (!s || !t) return null;

        const oi = outIdx[e.source] || 0;
        outIdx[e.source] = oi + 1;
        const ii = inIdx[e.target] || 0;
        inIdx[e.target] = ii + 1;

        const oTot = outCounts[e.source] || 1;
        const iTot = inCounts[e.target] || 1;
        const sy = s.y + (oi - (oTot - 1) / 2) * 8;
        const ty = t.y + (ii - (iTot - 1) / 2) * 9;

        const forward = t.x >= s.x;
        const x1 = forward ? s.x + s.w / 2 : s.x - s.w / 2;
        const x2 = forward ? t.x - t.w / 2 - 4 : t.x + t.w / 2 + 4;
        const dx = Math.max(40, Math.abs(x2 - x1) * 0.48) * (forward ? 1 : -1);
        const d = `M ${x1} ${sy} C ${x1 + dx} ${sy}, ${x2 - dx} ${ty}, ${x2} ${ty}`;

        const tParam = idx % 2 === 0 ? 0.45 : 0.56;
        const omt = 1 - tParam;
        const lx =
          omt ** 3 * x1 +
          3 * omt ** 2 * tParam * (x1 + dx) +
          3 * omt * tParam ** 2 * (x2 - dx) +
          tParam ** 3 * x2;
        const ly =
          omt ** 3 * sy +
          3 * omt ** 2 * tParam * sy +
          3 * omt * tParam ** 2 * ty +
          tParam ** 3 * ty;

        return { ...e, d, lx, ly, srcNode: s, dstNode: t };
      })
      .filter(Boolean);

    return { W, H, centerY, pos, routedEdges };
  }, [causalDag, nodeOffsets]);

  // Smooth free dragging of any node box on the Attack Chain Map
  useEffect(() => {
    const onMove = (ev) => {
      const d = dragRef.current;
      if (!d) return;
      const dist = Math.hypot(ev.clientX - d.startClientX, ev.clientY - d.startClientY);
      if (!d.moved && dist < 5) return;
      if (!d.moved) {
        d.moved = true;
        setDraggingId(d.nodeId);
      }
      const rect = svgRef.current?.getBoundingClientRect();
      const scaleX = rect && rect.width > 0 ? dagLayout.W / rect.width : 1;
      const scaleY = rect && rect.height > 0 ? dagLayout.H / rect.height : 1;
      const dx = d.origDx + (ev.clientX - d.startClientX) * scaleX;
      const dy = d.origDy + (ev.clientY - d.startClientY) * scaleY;
      setNodeOffsets((prev) => ({ ...prev, [d.nodeId]: { dx, dy } }));
    };
    const onUp = () => {
      const d = dragRef.current;
      if (!d) return;
      if (d.moved) {
        suppressClickRef.current = true;
        setTimeout(() => { suppressClickRef.current = false; }, 120);
      }
      dragRef.current = null;
      setDraggingId(null);
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
    return () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
    };
  }, [dagLayout.W, dagLayout.H]);

  const startDragNode = (nodeId, e) => {
    if (e.button !== undefined && e.button !== 0) return;
    e.stopPropagation();
    const cur = nodeOffsets[nodeId] || { dx: 0, dy: 0 };
    dragRef.current = {
      nodeId,
      startClientX: e.clientX,
      startClientY: e.clientY,
      origDx: cur.dx,
      origDy: cur.dy,
      moved: false,
    };
  };

  if (attackPaths.length === 0 && sortedFindings.length === 0) {
    return (
      <div className="panel subtle">
        <Empty title="No attack paths mapped">
          No exploitable chains were formed from the current findings on {targetLabel}.
        </Empty>
      </div>
    );
  }

  const metroH = dagLayout.H;
  const metroCenterY = dagLayout.centerY;

  // Multi-lane geometry
  const activePath = attackPaths.find((p) => p.id === selectedPathId) || attackPaths[0];
  const visiblePaths = selectedPathId === "all" ? attackPaths : [activePath];
  const svgWidth = 1080;
  const laneHeight = 148;
  const topPad = 50;
  const svgHeight = Math.max(240, topPad + visiblePaths.length * laneHeight + 28);
  const stageHeaders = ["1. Entrypoint", "2. Vulnerability", "3. Lateral Pivot", "4. Crown Jewels"];
  const colPositions = [132, 398, 668, 940];
  const getCoords = (laneIdx, stepIdx, totalSteps) => {
    const startX = 132;
    const endX = 940;
    const x = totalSteps <= 1 ? svgWidth / 2 : startX + (stepIdx / (totalSteps - 1)) * (endX - startX);
    const y = topPad + laneIdx * laneHeight + laneHeight / 2;
    return { x, y };
  };

  // Tree geometry
  const treeVulns = treeGraph.vulns;
  const treeH = Math.max(360, 80 + treeVulns.length * 88);

  return (
    <div className="stack-md">
      <div className="panel subtle">
        <div className="spread" style={{ marginBottom: viewMode === "lanes" ? 14 : 0, flexWrap: "wrap", gap: 12 }}>
          <div>
            <h3 className="row" style={{ fontSize: 17 }}>
              <Icon name="network-graph" size={18} style={{ color: "var(--critical)" }} /> Interactive AI Attack Chain Map
            </h3>
            <p className="muted" style={{ margin: "4px 0 0", fontSize: 13 }}>
              Traces remote entry through firewall and perimeter hosts into exploitable vectors and root compromise. Click any node to inspect details.
            </p>
          </div>
          <div className="chips" style={{ margin: 0 }}>
            <button type="button" className={"chip" + (viewMode === "metro" ? " active" : "")} onClick={() => setViewMode("metro")}>
              AI Attack Chain Map
            </button>
            <button type="button" className={"chip" + (viewMode === "lanes" ? " active" : "")} onClick={() => setViewMode("lanes")}>
              Multi-Chain Lanes ({attackPaths.length})
            </button>
            <button type="button" className={"chip" + (viewMode === "tree" ? " active" : "")} onClick={() => setViewMode("tree")}>
              Attack Tree ({treeVulns.length})
            </button>
          </div>
        </div>

        {viewMode === "lanes" && (
          <div className="chips">
            <button
              type="button"
              className={"chip" + (selectedPathId === "all" ? " active" : "")}
              onClick={() => { setSelectedPathId("all"); setSelectedStep(null); }}
            >
              <Icon name="globe" size={13} /> All Chains ({attackPaths.length})
            </button>
            {attackPaths.map((p) => (
              <button
                type="button"
                key={p.id}
                className={"chip" + (selectedPathId === p.id ? " active" : "")}
                onClick={() => { setSelectedPathId(p.id); setSelectedStep(null); }}
              >
                <span className="dot" style={{ background: SEV_COLOR[p.severity] || "#F97316" }} />
                {p.shortTitle}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Mode 1: Ultra-Compact Multi-Row Spaced AI Convergent Attack Chain Map */}
      {viewMode === "metro" && (
        <div
          className="attack-canvas-frame"
          style={{ position: "relative" }}
          onMouseLeave={() => setHoveredStep(null)}
        >
          <div className="map-overlay-top">
            <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
              <span className="map-legend-pill"><span style={{ width: 12, height: 2, background: "#06B6D4", display: "inline-block" }} /> Perimeter</span>
              <span className="map-legend-pill"><span className="dot" style={{ background: "#F97316" }} /> Foothold</span>
              <span className="map-legend-pill"><span className="dot" style={{ background: "#A855F7" }} /> Combined Pivot</span>
              <span className="map-legend-pill"><span className="dot" style={{ background: "#E5484D" }} /> Impact</span>
              {["critical", "high", "medium"].map((s) => (
                <button
                  key={s}
                  type="button"
                  className="map-legend-pill"
                  style={{
                    cursor: "pointer",
                    borderColor: sevFilter === s ? SEV_COLOR[s] : undefined,
                    background: sevFilter === s ? "rgba(95, 168, 255, 0.16)" : undefined,
                  }}
                  onClick={() => setSevFilter((prev) => (prev === s ? "all" : s))}
                >
                  <span className="dot" style={{ background: SEV_COLOR[s] }} />
                  {s}
                </button>
              ))}
            </div>
            <span className="pill info mono" style={{ letterSpacing: "0.06em" }}>
              <Icon name="network-graph" size={13} /> AI ATTACK CHAIN MAP · DRAG, HOVER OR CLICK
            </span>
          </div>

          {/* Floating Top-Right Inspector Card (previews on Hover, stays pinned on Click until dismissed) */}
          {(() => {
            const topCard = hoveredStep || (selectedStep?.nodeId ? selectedStep : null);
            const isPinnedCard = !hoveredStep && Boolean(selectedStep?.nodeId);
            if (!topCard) return null;
            return (
              <div
                className="map-hover-card"
                role="status"
                aria-live="polite"
                style={{
                  position: "absolute",
                  top: 52,
                  right: 16,
                  width: 336,
                  maxWidth: "calc(100% - 32px)",
                  zIndex: 14,
                  pointerEvents: isPinnedCard ? "auto" : "none",
                  background: "rgba(9, 14, 28, 0.95)",
                  backdropFilter: "blur(10px)",
                  border: `1px solid ${SEV_COLOR[(topCard.severity || "high").toLowerCase()] || "rgba(168, 85, 247, 0.55)"}`,
                  borderRadius: 12,
                  padding: "12px 14px",
                  boxShadow: "0 16px 38px rgba(0, 0, 0, 0.55)",
                }}
              >
                <div className="spread" style={{ gap: 8, marginBottom: 6 }}>
                  <div className="row" style={{ gap: 6 }}>
                    <span
                      className="pill info mono"
                      style={{ fontSize: 10, padding: "2px 8px", textTransform: "uppercase" }}
                    >
                      {topCard.phase}
                    </span>
                    {topCard.severity && (
                      <span
                        className="pill mono"
                        style={{
                          fontSize: 10,
                          padding: "2px 8px",
                          color: SEV_COLOR[topCard.severity] || "#F1F5F9",
                          borderColor: SEV_COLOR[topCard.severity] || "var(--border)",
                        }}
                      >
                        {topCard.severity.toUpperCase()}
                      </span>
                    )}
                  </div>
                  {isPinnedCard && (
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label="Unpin details card"
                      onClick={() => setSelectedStep(null)}
                      style={{ width: 22, height: 22, borderRadius: 6 }}
                    >
                      <Icon name="x" size={12} />
                    </button>
                  )}
                </div>
                <div style={{ fontWeight: 700, fontSize: 13.5, color: "#F8FAFC", lineHeight: 1.35, marginBottom: 5 }}>
                  {topCard.title}
                </div>
                <p style={{ margin: "0 0 8px", fontSize: 12, lineHeight: 1.45, color: "#94A3B8" }}>
                  {cleanPlainSummary(topCard.desc, 165)}
                </p>
                {topCard.requires?.length > 0 && (
                  <div style={{ fontSize: 11, color: "#DDD6FE", marginBottom: 4 }}>
                    <b style={{ color: "#C084FC" }}>Requires:</b> {topCard.requires.slice(0, 2).join(" + ")}
                  </div>
                )}
                {topCard.leadsTo?.length > 0 && (
                  <div style={{ fontSize: 11, color: "#FCA5A5", marginBottom: isPinnedCard ? 6 : 0 }}>
                    <b style={{ color: "#F87171" }}>Leads To:</b> {topCard.leadsTo[0]}
                  </div>
                )}
                {isPinnedCard && (
                  <div className="faint mono" style={{ fontSize: 10, marginTop: 4 }}>
                    Pinned · Click empty space or Esc to close
                  </div>
                )}
              </div>
            );
          })()}

          <div className="map-zoom-dock" aria-label="Graph zoom controls">
            <button type="button" onClick={() => setGraphZoom((z) => Math.min(1.6, +(z + 0.15).toFixed(2)))} aria-label="Zoom in">+</button>
            <button type="button" onClick={() => setGraphZoom((z) => Math.max(0.7, +(z - 0.15).toFixed(2)))} aria-label="Zoom out">-</button>
            <button type="button" onClick={() => setGraphZoom(1)} aria-label="Reset zoom" title="Reset zoom">⛶</button>
            {Object.keys(nodeOffsets).length > 0 && (
              <button
                type="button"
                onClick={() => setNodeOffsets({})}
                aria-label="Reset node positions"
                title="Reset node positions"
              >
                ↺
              </button>
            )}
          </div>

          <div style={{ transform: `scale(${graphZoom})`, transformOrigin: "top left", width: `${100 / Math.min(1, graphZoom)}%` }}>
            <svg
              ref={svgRef}
              className="attack-svg"
              viewBox={`0 0 ${dagLayout.W} ${metroH}`}
              role="img"
              aria-label="Interactive AI convergent multi-hop attack chain map"
              style={{ userSelect: "none" }}
            >
              <defs>
                <pattern id="metro-dots" width="28" height="28" patternUnits="userSpaceOnUse">
                  <circle cx="2" cy="2" r="0.95" fill="rgba(148, 163, 184, 0.14)" />
                </pattern>
                <filter id="glow-red" x="-20%" y="-20%" width="140%" height="140%">
                  <feDropShadow dx="0" dy="0" stdDeviation="3.5" floodColor="#E5484D" floodOpacity="0.35" />
                </filter>
                <filter id="glow-purple" x="-20%" y="-20%" width="140%" height="140%">
                  <feDropShadow dx="0" dy="0" stdDeviation="3.5" floodColor="#A855F7" floodOpacity="0.35" />
                </filter>
                <filter id="glow-cyan" x="-20%" y="-20%" width="140%" height="140%">
                  <feDropShadow dx="0" dy="0" stdDeviation="3" floodColor="#06B6D4" floodOpacity="0.32" />
                </filter>
                <marker id="m-cyan" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto">
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#06B6D4" />
                </marker>
                <marker id="m-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto">
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#E5484D" />
                </marker>
                <marker id="m-purple" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto">
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#A855F7" />
                </marker>
                <marker id="m-amber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto">
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#F59E0B" />
                </marker>
              </defs>

              <rect x="0" y="0" width={dagLayout.W} height={metroH} fill="#060A15" />
              <rect x="0" y="0" width={dagLayout.W} height={metroH} fill="url(#metro-dots)" />

              {/* Subtle Stage Guides */}
              {[
                { x: 215, label: "STAGE 1 · PERIMETER" },
                { x: 660, label: "STAGE 2 · MULTI-ROW FOOTHOLDS" },
                { x: 1035, label: "STAGE 3 · CHAINED PIVOTS" },
                { x: 1305, label: "STAGE 4 · TARGET IMPACTS" },
              ].map((col) => (
                <g key={col.label}>
                  <line x1={col.x} y1={58} x2={col.x} y2={metroH - 22} stroke="rgba(148,163,184,0.06)" strokeDasharray="4 6" />
                  <text x={col.x} y={44} textAnchor="middle" fontSize="9.5" fontWeight="700" className="mono" fill="#64748B" letterSpacing="0.08em">
                    {col.label}
                  </text>
                </g>
              ))}

              {/* Active Focus Node ID (Hovered takes instant visual priority over Selected) */}
              {(() => {
                const focusId = hoveredStep?.nodeId || selectedStep?.nodeId || null;
                const pNet = dagLayout.pos.get("internet") || { x: 82, y: metroCenterY, w: 96 };
                const pFw = dagLayout.pos.get("firewall") || { x: 226, y: metroCenterY, w: 96 };
                const pTgt = dagLayout.pos.get("target_app") || { x: 374, y: metroCenterY, w: 104 };
                const mkPerimeterCurve = (a, b) => {
                  const fwd = b.x >= a.x;
                  const x1 = fwd ? a.x + a.w / 2 : a.x - a.w / 2;
                  const x2 = fwd ? b.x - b.w / 2 - 4 : b.x + b.w / 2 + 4;
                  const dx = Math.max(24, Math.abs(x2 - x1) * 0.45) * (fwd ? 1 : -1);
                  return `M ${x1} ${a.y} C ${x1 + dx} ${a.y}, ${x2 - dx} ${b.y}, ${x2} ${b.y}`;
                };
                return (
                  <>
                    {/* Stage 1 Dynamic Perimeter Wires: Internet -> Firewall -> Target */}
                    <path d={mkPerimeterCurve(pNet, pFw)} fill="none" stroke="#06B6D4" strokeWidth="1.8" strokeDasharray="4 4" markerEnd="url(#m-cyan)" />
                    <path d={mkPerimeterCurve(pFw, pTgt)} fill="none" stroke="#06B6D4" strokeWidth="1.8" strokeDasharray="4 4" markerEnd="url(#m-cyan)" />

                    {/* Target -> Stage 2 Multi-Row Footholds */}
                    {causalDag.footholds.map((fh, idx) => {
                      const n = dagLayout.pos.get(fh.id);
                      if (!n) return null;
                      const fwd = n.x >= pTgt.x;
                      const x1 = fwd ? pTgt.x + pTgt.w / 2 : pTgt.x - pTgt.w / 2;
                      const y1 = pTgt.y + (idx - (causalDag.footholds.length - 1) / 2) * 3;
                      const x2 = fwd ? n.x - n.w / 2 - 4 : n.x + n.w / 2 + 4;
                      const y2 = n.y;
                      const dx = Math.max(36, Math.abs(x2 - x1) * 0.48) * (fwd ? 1 : -1);
                      const isLit = focusId === fh.id || focusId === "target_app";
                      const col = SEV_COLOR[fh.severity] || "#F97316";
                      return (
                        <path
                          key={`e-entry-${fh.id}`}
                          d={`M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`}
                          fill="none"
                          stroke={col}
                          strokeWidth={isLit ? 2.4 : 1.3}
                          strokeOpacity={focusId && !isLit ? 0.16 : 0.52}
                          strokeDasharray="4 4"
                          markerEnd="url(#m-red)"
                        />
                      );
                    })}

                    {/* Convergent Causal Edges: Foothold -> Pivot & Pivot/Foothold -> Impact */}
                    {dagLayout.routedEdges.map((edge) => {
                      const isLit = focusId === edge.source || focusId === edge.target;
                      const dimmed = focusId && !isLit;
                      const toImpact = edge.dstNode.stage === "impact";
                      const strokeCol = toImpact ? "#E5484D" : edge.dstNode.stage === "pivot" ? "#A855F7" : "#F59E0B";
                      const markerId = toImpact ? "url(#m-red)" : edge.dstNode.stage === "pivot" ? "url(#m-purple)" : "url(#m-amber)";
                      const pillW = Math.min(110, Math.max(54, (edge.label || "").length * 5.6 + 12));
                      return (
                        <g key={edge.id} style={{ opacity: dimmed ? 0.14 : 1, transition: "opacity 160ms ease" }}>
                          <path
                            d={edge.d}
                            fill="none"
                            stroke={strokeCol}
                            strokeWidth={isLit ? 2.6 : edge.animated ? 1.65 : 1.25}
                            strokeOpacity={isLit ? 0.96 : 0.58}
                            strokeDasharray={toImpact ? undefined : "5 4"}
                            markerEnd={markerId}
                            filter={isLit ? (toImpact ? "url(#glow-red)" : "url(#glow-purple)") : undefined}
                          />
                          {/* Render edge pill ONLY on highlighted focus path so default canvas stays clean & breathable */}
                          {isLit && (
                            <>
                              <rect
                                x={edge.lx - pillW / 2}
                                y={edge.ly - 9}
                                width={pillW}
                                height="17"
                                rx="4"
                                fill="#090F1E"
                                stroke={strokeCol}
                                strokeWidth="1"
                              />
                              <text
                                x={edge.lx}
                                y={edge.ly + 2}
                                textAnchor="middle"
                                fontSize="8.2"
                                fontWeight="700"
                                className="mono"
                                fill={toImpact ? "#FDA4AF" : "#E9D5FF"}
                              >
                                {shortText(edge.label, 16)}
                              </text>
                            </>
                          )}
                        </g>
                      );
                    })}
                  </>
                );
              })()}

              {/* .nth(0): Compact Internet Pill (Step 1) */}
              {(() => {
                const p = dagLayout.pos.get("internet") || { x: 82, y: metroCenterY };
                const data = {
                  nodeId: "internet",
                  stepNum: 1,
                  phase: "Recon",
                  severity: "info",
                  title: "Internet Threat Surface",
                  desc: `External unauthenticated attacker surface originating across public Internet toward ${cleanHost}.`,
                  mitigation: "Apply WAF rules, rate limiting, and restrict non-essential public routes.",
                };
                return (
                  <g
                    className="attack-node-hit"
                    transform={`translate(${p.x}, ${p.y})`}
                    style={{ cursor: draggingId === "internet" ? "grabbing" : "grab", touchAction: "none" }}
                    role="button"
                    tabIndex={0}
                    onPointerDown={(e) => startDragNode("internet", e)}
                    onMouseEnter={() => { if (!draggingId) setHoveredStep(data); }}
                    onClick={() => toggleSelectStep(data)}
                  >
                    <rect x="-48" y="-17" width="96" height="34" rx="8" fill="#0B1322" stroke="#10B981" strokeWidth="1.4" filter="url(#glow-cyan)" />
                    <g transform="translate(-37,-7)" color="#10B981"><Icon name="globe" size={14} /></g>
                    <text x="6" y="3.5" textAnchor="middle" fontSize="10.5" fontWeight="600" fill="#E2E8F0">Internet</text>
                  </g>
                );
              })()}

              {/* .nth(1): Compact Firewall Pill (Step 1) */}
              {(() => {
                const p = dagLayout.pos.get("firewall") || { x: 226, y: metroCenterY };
                const data = {
                  nodeId: "firewall",
                  stepNum: 1,
                  phase: "Perimeter",
                  severity: "info",
                  title: "Edge Gateway / Firewall",
                  desc: "Perimeter ingress filtering and TLS termination ahead of the application runtime.",
                  mitigation: "Enforce strict CSP, HSTS, rate limits, and anomaly detection.",
                };
                return (
                  <g
                    className="attack-node-hit"
                    transform={`translate(${p.x}, ${p.y})`}
                    style={{ cursor: draggingId === "firewall" ? "grabbing" : "grab", touchAction: "none" }}
                    role="button"
                    tabIndex={0}
                    onPointerDown={(e) => startDragNode("firewall", e)}
                    onMouseEnter={() => { if (!draggingId) setHoveredStep(data); }}
                    onClick={() => toggleSelectStep(data)}
                  >
                    <rect x="-48" y="-17" width="96" height="34" rx="8" fill="#0B1322" stroke="#06B6D4" strokeWidth="1.4" filter="url(#glow-cyan)" />
                    <g transform="translate(-36,-7)" color="#06B6D4"><Icon name="shield" size={14} /></g>
                    <text x="8" y="3.5" textAnchor="middle" fontSize="10.5" fontWeight="600" fill="#E2E8F0">Firewall</text>
                  </g>
                );
              })()}

              {/* .nth(2): Compact Target App Pill (Step 1) */}
              {(() => {
                const p = dagLayout.pos.get("target_app") || { x: 374, y: metroCenterY };
                const data = {
                  nodeId: "target_app",
                  stepNum: 1,
                  phase: "Target Surface",
                  severity: "info",
                  title: cleanHost,
                  desc: `Primary scanned application surface (${targetLabel}) exposing ${sortedFindings.length} verified findings feeding ${causalDag.pivots.length} chained attack pivots.`,
                  mitigation: "Patch upstream footholds cleanly and isolate sensitive administrative routes.",
                };
                return (
                  <g
                    className="attack-node-hit"
                    transform={`translate(${p.x}, ${p.y})`}
                    style={{ cursor: draggingId === "target_app" ? "grabbing" : "grab", touchAction: "none" }}
                    role="button"
                    tabIndex={0}
                    onPointerDown={(e) => startDragNode("target_app", e)}
                    onMouseEnter={() => { if (!draggingId) setHoveredStep(data); }}
                    onClick={() => toggleSelectStep(data)}
                  >
                    <rect x="-52" y="-18" width="104" height="36" rx="8" fill="#0B1528" stroke="#38BDF8" strokeWidth="1.6" filter="url(#glow-cyan)" />
                    <g transform="translate(-42,-7)" color="#38BDF8"><Icon name="server" size={14} /></g>
                    <text x="8" y="3.5" textAnchor="middle" fontSize="9.8" fontWeight="700" className="mono" fill="#F1F5F9">{shortText(cleanHost, 12)}</text>
                  </g>
                );
              })()}

              {/* .nth(3+): Stage 2 Compact Multi-Row Foothold Pills (Step 2) */}
              {causalDag.footholds.map((fh) => {
                const pos = dagLayout.pos.get(fh.id);
                if (!pos) return null;
                const sev = fh.severity || "high";
                const accent = SEV_COLOR[sev] || "#F97316";
                const focusId = hoveredStep?.nodeId || selectedStep?.nodeId || null;
                const isSel = focusId === fh.id;
                const related = !focusId || isSel || dagLayout.routedEdges.some((e) => (e.source === fh.id && e.target === focusId) || (e.target === fh.id && e.source === focusId));
                const leadsTo = dagLayout.routedEdges
                  .filter((e) => e.source === fh.id)
                  .map((e) => `${e.label} -> ${e.dstNode.title}`);
                const data = {
                  nodeId: fh.id,
                  stepNum: 2,
                  phase: "Initial Foothold",
                  severity: sev,
                  title: fh.title,
                  desc: fh.desc,
                  mitigation: fh.mitigation,
                  leadsTo,
                };

                return (
                  <g
                    key={fh.id}
                    className="attack-node-hit"
                    transform={`translate(${pos.x}, ${pos.y})`}
                    style={{ opacity: related ? 1 : 0.3, transition: draggingId === fh.id ? "none" : "opacity 160ms ease", cursor: draggingId === fh.id ? "grabbing" : "grab", touchAction: "none" }}
                    role="button"
                    tabIndex={0}
                    aria-label={`Inspect ${fh.title}`}
                    onPointerDown={(e) => startDragNode(fh.id, e)}
                    onMouseEnter={() => { if (!draggingId) setHoveredStep(data); }}
                    onClick={() => toggleSelectStep(data)}
                  >
                    <rect
                      x={-pos.w / 2}
                      y={-pos.h / 2}
                      width={pos.w}
                      height={pos.h}
                      rx="9"
                      fill={isSel ? "#19223B" : "#0C1222"}
                      stroke={accent}
                      strokeWidth={isSel ? 2.2 : 1.3}
                      filter={isSel || sev === "critical" ? "url(#glow-red)" : undefined}
                    />
                    <g transform={`translate(${-pos.w / 2 + 10}, -6.5)`} color={accent}>
                      <Icon name="skull" size={13} />
                    </g>
                    <text x={-pos.w / 2 + 29} y="3.5" fontSize="10" fontWeight="600" fill="#F1F5F9">
                      {shortText(fh.title, 18)}
                    </text>
                    <circle cx={pos.w / 2 - 9} cy="0" r="3" fill={accent} />
                  </g>
                );
              })}

              {/* Stage 3: Compact Convergent Chained Pivot Pills (Step 3) */}
              {causalDag.pivots.map((pv) => {
                const pos = dagLayout.pos.get(pv.id);
                if (!pos) return null;
                const inCount = causalDag.inboundCount[pv.id] || 0;
                const focusId = hoveredStep?.nodeId || selectedStep?.nodeId || null;
                const isSel = focusId === pv.id;
                const related = !focusId || isSel || dagLayout.routedEdges.some((e) => (e.source === pv.id && e.target === focusId) || (e.target === pv.id && e.source === focusId));
                const requires = dagLayout.routedEdges
                  .filter((e) => e.target === pv.id)
                  .map((e) => `${e.srcNode.title} (${e.label})`);
                const leadsTo = dagLayout.routedEdges
                  .filter((e) => e.source === pv.id)
                  .map((e) => `${e.label} -> ${e.dstNode.title}`);
                const data = {
                  nodeId: pv.id,
                  stepNum: 3,
                  phase: inCount >= 2 ? `Convergent Chain (${inCount} Vulns)` : "Chained Escalation",
                  severity: pv.severity || "high",
                  title: pv.title,
                  desc: pv.desc,
                  mitigation: pv.mitigation,
                  requires,
                  leadsTo,
                };

                return (
                  <g
                    key={pv.id}
                    className="attack-node-hit"
                    transform={`translate(${pos.x}, ${pos.y})`}
                    style={{ opacity: related ? 1 : 0.3, transition: draggingId === pv.id ? "none" : "opacity 160ms ease", cursor: draggingId === pv.id ? "grabbing" : "grab", touchAction: "none" }}
                    role="button"
                    tabIndex={0}
                    aria-label={`Inspect chained pivot ${pv.title}`}
                    onPointerDown={(e) => startDragNode(pv.id, e)}
                    onMouseEnter={() => { if (!draggingId) setHoveredStep(data); }}
                    onClick={() => toggleSelectStep(data)}
                  >
                    <rect
                      x={-pos.w / 2}
                      y={-pos.h / 2}
                      width={pos.w}
                      height={pos.h}
                      rx="10"
                      fill={isSel ? "#22143B" : "#140D26"}
                      stroke="#A855F7"
                      strokeWidth={isSel ? 2.4 : 1.5}
                      filter="url(#glow-purple)"
                    />
                    <g transform={`translate(${-pos.w / 2 + 10}, -6.5)`} color="#C084FC">
                      <Icon name="zap" size={13} />
                    </g>
                    <text x={-pos.w / 2 + 28} y="3.5" fontSize="10" fontWeight="600" fill="#F5F3FF">
                      {shortText(pv.title, 18)}
                    </text>
                    {inCount >= 2 && (
                      <>
                        <rect x={pos.w / 2 - 26} y={-pos.h / 2 - 7} width="24" height="13" rx="4" fill="#A855F7" />
                        <text x={pos.w / 2 - 14} y={-pos.h / 2 + 2.5} textAnchor="middle" fontSize="8" fontWeight="800" className="mono" fill="#FFFFFF">
                          {inCount}+
                        </text>
                      </>
                    )}
                  </g>
                );
              })}

              {/* Stage 4: Compact Crown Jewel Impact Pills (Step 4) */}
              {causalDag.impacts.map((imp) => {
                const pos = dagLayout.pos.get(imp.id);
                if (!pos) return null;
                const isRoot = /root|server|shell/i.test(imp.title || "");
                const accent = isRoot ? "#E5484D" : "#F97316";
                const focusId = hoveredStep?.nodeId || selectedStep?.nodeId || null;
                const isSel = focusId === imp.id;
                const related = !focusId || isSel || dagLayout.routedEdges.some((e) => e.target === imp.id && e.source === focusId);
                const requires = dagLayout.routedEdges
                  .filter((e) => e.target === imp.id)
                  .map((e) => `${e.srcNode.title} (${e.label})`);
                const data = {
                  nodeId: imp.id,
                  stepNum: 4,
                  phase: "Crown Jewel Impact",
                  severity: imp.severity || "critical",
                  title: imp.title,
                  desc: imp.desc,
                  mitigation: imp.mitigation,
                  requires,
                };

                return (
                  <g
                    key={imp.id}
                    className="attack-node-hit"
                    transform={`translate(${pos.x}, ${pos.y})`}
                    style={{ opacity: related ? 1 : 0.3, transition: draggingId === imp.id ? "none" : "opacity 160ms ease", cursor: draggingId === imp.id ? "grabbing" : "grab", touchAction: "none" }}
                    role="button"
                    tabIndex={0}
                    aria-label={`Inspect impact ${imp.title}`}
                    onPointerDown={(e) => startDragNode(imp.id, e)}
                    onMouseEnter={() => { if (!draggingId) setHoveredStep(data); }}
                    onClick={() => toggleSelectStep(data)}
                  >
                    <rect
                      x={-pos.w / 2}
                      y={-pos.h / 2}
                      width={pos.w}
                      height={pos.h}
                      rx="10"
                      fill={isSel ? "#2E0E1A" : "#1B0912"}
                      stroke={accent}
                      strokeWidth={isSel ? 2.4 : 1.6}
                      filter="url(#glow-red)"
                    />
                    <g transform={`translate(${-pos.w / 2 + 10}, -6.5)`} color={accent}>
                      <Icon name="skull" size={13} />
                    </g>
                    <text x={-pos.w / 2 + 28} y="3.5" fontSize="10" fontWeight="700" fill="#FECDD3">
                      {shortText(imp.title, 18)}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </div>
      )}

      {/* Mode 2: Multi-Chain Kill-Chain Swimlanes SVG */}
      {viewMode === "lanes" && (
        <div className="attack-canvas-frame" style={{ position: "relative" }}>
          <div className="map-zoom-dock" aria-label="Graph zoom controls">
            <button type="button" onClick={() => setGraphZoom((z) => Math.min(1.6, +(z + 0.15).toFixed(2)))} aria-label="Zoom in">+</button>
            <button type="button" onClick={() => setGraphZoom((z) => Math.max(0.7, +(z - 0.15).toFixed(2)))} aria-label="Zoom out">-</button>
            <button type="button" onClick={() => setGraphZoom(1)} aria-label="Reset zoom">⛶</button>
          </div>
          <div style={{ transform: `scale(${graphZoom})`, transformOrigin: "top left", width: `${100 / Math.min(1, graphZoom)}%` }}>
            <svg
              className="attack-svg"
              viewBox={`0 0 ${svgWidth} ${svgHeight}`}
              role="img"
              aria-label="Interactive kill chain attack topology graph"
            >
              <defs>
                <pattern id="ag-grid" width="32" height="32" patternUnits="userSpaceOnUse">
                  <path d="M 32 0 L 0 0 0 32" fill="none" stroke="rgba(95, 168, 255, 0.06)" strokeWidth="1" />
                </pattern>
                <marker id="ag-arrow-active" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#5FA8FF" />
                </marker>
                <marker id="ag-arrow-crit" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#E5484D" />
                </marker>
              </defs>

              <rect x="0" y="0" width={svgWidth} height={svgHeight} fill="url(#ag-grid)" rx="12" />

              {stageHeaders.map((hdr, idx) => (
                <g key={hdr}>
                  <line x1={colPositions[idx]} y1={34} x2={colPositions[idx]} y2={svgHeight - 16} stroke="rgba(255,255,255,0.06)" strokeDasharray="4 5" />
                  <text x={colPositions[idx]} y={22} textAnchor="middle" fontSize="11.5" fontWeight="600" className="mono" fill="var(--muted)">{hdr}</text>
                </g>
              ))}

              {visiblePaths.map((path, laneIdx) => {
                const pathSevColor = SEV_COLOR[path.severity] || "#F97316";
                const isFocusedPath = selectedStep?.pathId === path.id || visiblePaths.length === 1 || laneIdx === 0;
                const fullCurveParts = [];

                return (
                  <g key={`edges-${path.id}`}>
                    {path.steps.slice(0, -1).map((st, sIdx) => {
                      const p1 = getCoords(laneIdx, sIdx, path.steps.length);
                      const p2 = getCoords(laneIdx, sIdx + 1, path.steps.length);
                      const x1 = p1.x + 105;
                      const y1 = p1.y;
                      const x2 = p2.x - 109;
                      const y2 = p2.y;
                      const mx = (x1 + x2) / 2;
                      const d = `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`;
                      if (sIdx === 0) fullCurveParts.push(`M ${p1.x} ${p1.y}`);
                      fullCurveParts.push(`L ${p2.x} ${p2.y}`);
                      const isFinalSeg = sIdx === path.steps.length - 2;
                      return (
                        <path
                          key={`edge-${path.id}-${sIdx}`}
                          d={d}
                          fill="none"
                          stroke={isFinalSeg ? pathSevColor : "rgba(95, 168, 255, 0.6)"}
                          strokeOpacity={isFocusedPath ? 0.92 : 0.45}
                          strokeWidth={isFocusedPath ? 2.2 : 1.5}
                          markerEnd={isFinalSeg ? "url(#ag-arrow-crit)" : "url(#ag-arrow-active)"}
                        />
                      );
                    })}
                    {isFocusedPath && fullCurveParts.length > 0 && (
                      <circle r="4" fill="#FFFFFF" className="attack-flow-dot" style={{ offsetPath: `path('${fullCurveParts.join(" ")}')` }} />
                    )}
                  </g>
                );
              })}

              {visiblePaths.map((path, laneIdx) => {
                const pathSevColor = SEV_COLOR[path.severity] || "#F97316";
                return (
                  <g key={`nodes-${path.id}`}>
                    {path.steps.map((st, sIdx) => {
                      const { x, y } = getCoords(laneIdx, sIdx, path.steps.length);
                      const nodeSev = SEV_COLOR[st.severity] || STAGE_COLOR(st.stepNum, path.steps.length, pathSevColor);
                      const accent = sIdx === path.steps.length - 1 ? "#E5484D" : nodeSev;
                      const isSel = selectedStep?.pathId === path.id && selectedStep?.stepNum === st.stepNum;
                      const boxW = 210;
                      const boxH = 92;
                      const titleLines = wrapLines(st.title, 26);

                      return (
                        <g
                          key={`node-${path.id}-${st.stepNum}`}
                          className="attack-node-hit"
                          transform={`translate(${x}, ${y})`}
                          role="button"
                          tabIndex={0}
                          aria-label={`Inspect ${path.title} step ${st.stepNum}: ${st.title}`}
                          onClick={() => setSelectedStep({ ...st, pathId: path.id, pathName: path.title, mitigation: path.mitigation })}
                        >
                          <title>{`${st.phase}: ${st.title}\n${st.desc}`}</title>
                          {isSel && <rect x={-boxW / 2 - 4} y={-boxH / 2 - 4} width={boxW + 8} height={boxH + 8} rx="14" fill="none" stroke={accent} strokeOpacity="0.55" strokeWidth="2" />}
                          <rect className="attack-node-box" x={-boxW / 2} y={-boxH / 2} width={boxW} height={boxH} rx="11" fill={isSel ? "rgba(25, 34, 62, 0.98)" : "rgba(15, 22, 42, 0.94)"} stroke={isSel ? accent : "rgba(255, 255, 255, 0.16)"} strokeWidth={isSel ? 2 : 1.15} />
                          <rect x={-boxW / 2} y={-boxH / 2 + 10} width="3.5" height={boxH - 20} rx="2" fill={accent} />
                          <text x={-boxW / 2 + 14} y={-boxH / 2 + 20} fontSize="10" fontWeight="600" className="mono" fill={accent}>
                            {shortText(`${st.stepNum}. ${st.phase.toUpperCase()}`, 26)}
                          </text>
                          <text x={-boxW / 2 + 14} y={-2} fontSize="12" fontWeight="600" fill="#F1F5F9">{titleLines[0]}</text>
                          {titleLines[1] && <text x={-boxW / 2 + 14} y={14} fontSize="12" fontWeight="600" fill="#F1F5F9">{titleLines[1]}</text>}
                          <text x={-boxW / 2 + 14} y={33} fontSize="10" fill="#94A3B8">{shortText(st.desc, 31)}</text>
                        </g>
                      );
                    })}
                  </g>
                );
              })}
            </svg>
          </div>
        </div>
      )}

      {/* Mode 3: Multi-Branching Attack Topology Tree */}
      {viewMode === "tree" && (
        <div className="attack-canvas-frame" style={{ position: "relative" }}>
          <div className="map-zoom-dock" aria-label="Graph zoom controls">
            <button type="button" onClick={() => setGraphZoom((z) => Math.min(1.6, +(z + 0.15).toFixed(2)))} aria-label="Zoom in">+</button>
            <button type="button" onClick={() => setGraphZoom((z) => Math.max(0.7, +(z - 0.15).toFixed(2)))} aria-label="Zoom out">-</button>
            <button type="button" onClick={() => setGraphZoom(1)} aria-label="Reset zoom">⛶</button>
          </div>
          <div style={{ transform: `scale(${graphZoom})`, transformOrigin: "top left", width: `${100 / Math.min(1, graphZoom)}%` }}>
            <svg className="attack-svg" viewBox={`0 0 1080 ${treeH}`} role="img" aria-label="Multi-branching attack surface topology tree">
              <defs>
                <pattern id="ag-tree-grid" width="32" height="32" patternUnits="userSpaceOnUse">
                  <path d="M 32 0 L 0 0 0 32" fill="none" stroke="rgba(95, 168, 255, 0.06)" strokeWidth="1" />
                </pattern>
              </defs>
              <rect x="0" y="0" width="1080" height={treeH} fill="url(#ag-tree-grid)" rx="12" />
              {[
                [140, "TARGET PERIMETER"],
                [520, "EXPLOITABLE VULNERABILITIES"],
                [920, "CROWN JEWEL IMPACTS"],
              ].map(([cx, label]) => (
                <text key={label} x={cx} y={24} textAnchor="middle" fontSize="11" fontWeight="600" className="mono" fill="var(--muted)">{label}</text>
              ))}
              {treeVulns.map((v, idx) => {
                const vy = 76 + idx * 82;
                const rootY = treeH / 2;
                const vColor = SEV_COLOR[v.severity] || "#F97316";
                const crownIdx = /sql|backup|key|db|dump|exposed/i.test(v.title || "") ? 0 : 1;
                const crownY = treeH / 2 + (crownIdx === 0 ? -68 : 68);
                return (
                  <g key={`tree-edges-${idx}`}>
                    <path d={`M 245 ${rootY} C 320 ${rootY}, 320 ${vy}, 375 ${vy}`} fill="none" stroke="rgba(95, 168, 255, 0.55)" strokeWidth="1.8" />
                    <path d={`M 665 ${vy} C 745 ${vy}, 745 ${crownY}, 805 ${crownY}`} fill="none" stroke={vColor} strokeOpacity="0.78" strokeWidth="2" />
                  </g>
                );
              })}
              <g transform={`translate(140, ${treeH / 2})`}>
                <rect x="-105" y="-36" width="210" height="72" rx="11" fill="rgba(18, 28, 54, 0.96)" stroke="#5FA8FF" strokeWidth="1.6" />
                <text x="0" y="-10" textAnchor="middle" fontSize="10" className="mono" fontWeight="600" fill="#5FA8FF">PUBLIC SURFACE</text>
                <text x="0" y="10" textAnchor="middle" fontSize="12.5" fontWeight="600" fill="#F1F5F9">{shortText(treeGraph.root.label, 24)}</text>
              </g>
              {treeVulns.map((v, idx) => {
                const vy = 76 + idx * 82;
                const vColor = SEV_COLOR[v.severity] || "#F97316";
                const tLines = wrapLines(v.title, 34);
                return (
                  <g
                    key={`tree-v-${idx}`}
                    className="attack-node-hit"
                    transform={`translate(520, ${vy})`}
                    onClick={() =>
                      setSelectedStep({
                        stepNum: 2,
                        phase: "Vulnerability Vector",
                        title: v.title,
                        desc: `${(v.severity || "medium").toUpperCase()} • ${v.cve || v.cve_id || "OWASP"} • ${v.asset || targetLabel}`,
                        mitigation: v.remediation || "Apply security patch and verify authorization boundaries.",
                      })
                    }
                  >
                    <rect x="-145" y="-32" width="290" height="64" rx="10" fill="rgba(15, 22, 42, 0.95)" stroke={vColor} strokeOpacity="0.7" strokeWidth="1.3" />
                    <rect x="-145" y="-24" width="4" height="48" rx="2" fill={vColor} />
                    <text x="-132" y="-11" fontSize="10" className="mono" fontWeight="600" fill={vColor}>{(v.severity || "high").toUpperCase()} • {v.cve || v.cve_id || "OWASP"}</text>
                    <text x="-132" y="6" fontSize="11.5" fontWeight="600" fill="#F1F5F9">{tLines[0]}</text>
                    {tLines[1] && <text x="-132" y="21" fontSize="11.5" fontWeight="600" fill="#CBD5E1">{tLines[1]}</text>}
                  </g>
                );
              })}
              {treeGraph.crowns.map((cn, cIdx) => {
                const cy = treeH / 2 + (cIdx === 0 ? -68 : 68);
                const cLines = wrapLines(cn.label, 24);
                return (
                  <g key={cn.id} transform={`translate(920, ${cy})`}>
                    <rect x="-115" y="-38" width="230" height="76" rx="11" fill="rgba(42, 16, 28, 0.94)" stroke="#E5484D" strokeWidth="1.6" />
                    <text x="-100" y="-15" fontSize="10" className="mono" fontWeight="600" fill="#E5484D">CROWN JEWEL IMPACT</text>
                    <text x="-100" y="3" fontSize="12" fontWeight="600" fill="#F8FAFC">{cLines[0]}</text>
                    {cLines[1] && <text x="-100" y="19" fontSize="12" fontWeight="600" fill="#CBD5E1">{cLines[1]}</text>}
                  </g>
                );
              })}
            </svg>
          </div>
        </div>
      )}

      {/* Selected Step / Node Inspector */}
      {selectedStep && (
        <div className="panel subtle attack-step-inspector" style={{ borderColor: "var(--border-strong)" }}>
          <div className="spread" style={{ marginBottom: 10 }}>
            <div className="row" style={{ gap: 10 }}>
              <span className="pill ok">Step {selectedStep.stepNum} Inspector</span>
              <span className="pill info">{selectedStep.phase}</span>
              <b style={{ fontSize: 15 }}>{selectedStep.title}</b>
            </div>
            <button type="button" className="btn small ghost" onClick={() => setSelectedStep(null)}>
              <Icon name="x" size={14} /> Close
            </button>
          </div>

          <p className="body-secondary" style={{ margin: "0 0 14px" }}>{cleanPlainSummary(selectedStep.desc, 600)}</p>

          {(selectedStep.requires?.length > 0 || selectedStep.leadsTo?.length > 0) && (
            <div className="grid-2" style={{ marginBottom: 14 }}>
              {selectedStep.requires?.length > 0 && (
                <div className="panel well">
                  <b className="row" style={{ color: "#C084FC", fontSize: 12, marginBottom: 6 }}>
                    <Icon name="zap" size={13} /> Combined Prerequisites ({selectedStep.requires.length})
                  </b>
                  <ul style={{ margin: 0, paddingLeft: 16, color: "var(--muted)", fontSize: 12, lineHeight: 1.55 }}>
                    {selectedStep.requires.map((r, i) => <li key={i}>{r}</li>)}
                  </ul>
                </div>
              )}
              {selectedStep.leadsTo?.length > 0 && (
                <div className="panel well">
                  <b className="row" style={{ color: "var(--critical)", fontSize: 12, marginBottom: 6 }}>
                    <Icon name="arrow-right" size={13} /> Escalates &amp; Unlocks ({selectedStep.leadsTo.length})
                  </b>
                  <ul style={{ margin: 0, paddingLeft: 16, color: "var(--muted)", fontSize: 12, lineHeight: 1.55 }}>
                    {selectedStep.leadsTo.map((l, i) => <li key={i}>{l}</li>)}
                  </ul>
                </div>
              )}
            </div>
          )}

          <div className="grid-2">
            <div className="panel well">
              <b className="row" style={{ color: "var(--high)", fontSize: 12.5, marginBottom: 6 }}>
                <Icon name="target" size={14} /> ATT&amp;CK Stage Technique
              </b>
              <div className="muted" style={{ fontSize: 12.5, lineHeight: 1.5 }}>
                {selectedStep.stepNum === 1 && "T1190: Public-facing attack surface discovery across exposed HTTP or network listeners."}
                {selectedStep.stepNum === 2 && "T1552 / T1190: Direct vulnerability exploitation yielding unauthorized access or secrets."}
                {selectedStep.stepNum === 3 && "T1078: Lateral reuse of obtained tokens, sessions, or service credentials."}
                {selectedStep.stepNum >= 4 && "T1567: Unauthorized access or exfiltration against target crown jewel assets."}
              </div>
            </div>

            <div className="panel well">
              <b className="row" style={{ color: "var(--ok)", fontSize: 12.5, marginBottom: 6 }}>
                <Icon name="shield" size={14} /> Kill-Chain Countermeasure
              </b>
              <div className="muted" style={{ fontSize: 12.5, lineHeight: 1.5 }}>
                {selectedStep.mitigation}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Interactive Path Step Cards */}
      <div className="panel" style={{ background: "var(--well)" }}>
        <div className="stack-lg">
          {visiblePaths.map((path) => (
            <div key={path.id} className="stack-sm">
              <div className="spread" style={{ borderBottom: "1px solid var(--border)", paddingBottom: 10 }}>
                <div className="row" style={{ gap: 10 }}>
                  <SevPill severity={path.severity} />
                  <b style={{ fontSize: 14 }}>{path.title}</b>
                </div>
                <span className="muted mono" style={{ fontSize: 12 }}>{path.estimatedTime}</span>
              </div>

              <div className="attack-grid">
                {path.steps.map((st) => {
                  const isSelected = selectedStep?.stepNum === st.stepNum && selectedStep?.pathId === path.id;
                  const isCrown = st.stepNum === path.steps.length;
                  const isVuln = st.stepNum === 2;

                  return (
                    <button
                      type="button"
                      key={st.stepNum}
                      className={
                        "attack-step-card" +
                        (isSelected ? " selected" : "") +
                        (isCrown ? " crown" : isVuln ? " vuln" : "")
                      }
                      onClick={() => setSelectedStep({ ...st, pathId: path.id, pathName: path.title, mitigation: path.mitigation })}
                    >
                      <div className="spread">
                        <span className={"pill " + (isCrown ? "bad" : isVuln ? "warn" : "info")}>
                          Step {st.stepNum}
                        </span>
                        <span className="faint mono" style={{ fontSize: 11 }}>{st.phase}</span>
                      </div>

                      <b style={{ fontSize: 13.5, lineHeight: 1.35, color: "var(--text)" }}>{st.title}</b>
                      <p className="muted" style={{ margin: 0, fontSize: 12, lineHeight: 1.5, flex: 1 }}>{st.desc}</p>

                      <div className="row" style={{ gap: 4, fontSize: 11.5, color: isCrown ? "var(--critical)" : "var(--accent2)", fontWeight: 500 }}>
                        <span>Inspect step</span>
                        <Icon name="chevron" size={12} />
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Scenario Analysis Breakdown */}
      <div className="panel subtle">
        <h3 className="row" style={{ fontSize: 16, marginBottom: 14 }}>
          <Icon name="shield" size={17} style={{ color: "var(--accent2)" }} /> Detailed Attack Scenarios &amp; Mitigations
        </h3>

        <div className="stack-md">
          {attackPaths.map((p) => (
            <div key={p.id} className="panel well">
              <div className="spread" style={{ marginBottom: 12 }}>
                <div>
                  <div className="row" style={{ gap: 8 }}>
                    <SevPill severity={p.severity} />
                    <b style={{ fontSize: 15 }}>{p.title}</b>
                  </div>
                  <div className="row muted" style={{ fontSize: 12, marginTop: 6, gap: 14 }}>
                    <span className="row" style={{ gap: 5 }}><Icon name="users" size={13} /> {p.attackerProfile}</span>
                    <span className="row" style={{ gap: 5 }}><Icon name="clock" size={13} /> Time to Exploit: {p.estimatedTime}</span>
                  </div>
                </div>
                <div className="row" style={{ gap: 6 }}>
                  <span className="pill info">C: {p.cia.c}</span>
                  <span className="pill warn">I: {p.cia.i}</span>
                  <span className="pill">A: {p.cia.a}</span>
                </div>
              </div>

              <div className="note" style={{ marginBottom: 0 }}>
                <b style={{ color: "var(--ok)" }}>Recommended Mitigation:</b> {p.mitigation}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
