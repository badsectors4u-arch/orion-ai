import { useCallback, useEffect, useState } from "react";
import { api, saveFile, session, viewReport } from "../api.js";
import { ScoreRing, SeverityStackedBar } from "../charts.jsx";
import { useApp } from "../context.jsx";
import { Icon } from "../icons.jsx";
import { Empty, ErrorBox, Floating, Progress, SevCounts, SevPill, Spinner, StatusPill } from "../ui.jsx";
import { SEVS, ago, cap, errMsg, fmtDate, statusLabel } from "../util.js";
import { AttackGraphView } from "./AttackGraphView.jsx";
import { FindingDetail } from "./FindingDetail.jsx";
import { TargetReconIntel } from "./TargetReconIntel.jsx";

export { AttackGraphView, FindingDetail, TargetReconIntel };

const DONE = ["success", "failed", "cancelled"];

/* ---------- Copy to clipboard helper ---------- */
export function CopyButton({ text, label = "Copy" }) {
  const [copied, setCopied] = useState(false);
  const handleCopy = async (e) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };
  return (
    <button type="button" className="btn small ghost" onClick={handleCopy} title="Copy to clipboard">
      <Icon name={copied ? "check" : "copy"} size={13} /> {copied ? "Copied" : label}
    </button>
  );
}

/* ---------- CVSS v3.1 Pill ---------- */
export function CvssPill({ score }) {
  if (score === null || score === undefined) return null;
  const num = (typeof score === "number" ? score : parseFloat(score)).toFixed(1);
  const val = parseFloat(num);
  let cls = "pill";
  if (val >= 9.0) cls += " bad";
  else if (val >= 7.0) cls += " warn";
  else if (val >= 4.0) cls += " pending";
  else cls += " info";
  return <span className={cls}>CVSS {num}</span>;
}

/** Floating window with a back stack: views are {title, size?, render(nav)}. */
export function Navigator({ root, initial = [], onClose }) {
  const [stack, setStack] = useState(() => [root, ...initial]);
  const top = stack[stack.length - 1];
  const nav = {
    push: (v) => setStack((s) => [...s, v]),
    pop: () => setStack((s) => (s.length > 1 ? s.slice(0, -1) : s)),
  };
  return (
    <Floating title={top.title} size={top.size || root.size || "wide"} onClose={onClose} onBack={stack.length > 1 ? nav.pop : undefined}>
      {top.render(nav)}
    </Floating>
  );
}

/* ---------- Reusable Inline-Confirmed Delete Scan Button ---------- */
export function DeleteScanButton({
  scanId,
  label = "Delete",
  compact = false,
  disabled = false,
  onDeleted,
  onError,
}) {
  const [confirming, setConfirming] = useState(false);
  const [deleting, setDeleting] = useState(false);

  async function confirmDelete(e) {
    e && e.stopPropagation();
    setDeleting(true);
    onError?.("");
    try {
      await api.del(`/scans/${scanId}`);
      setConfirming(false);
      onDeleted?.(scanId);
    } catch (err) {
      onError?.(errMsg(err));
    } finally {
      setDeleting(false);
    }
  }

  if (confirming) {
    return (
      <span className="row" style={{ gap: 6, flexWrap: "nowrap" }} onClick={(e) => e.stopPropagation()}>
        <button
          type="button"
          className={`btn danger${compact ? " small" : ""}`}
          disabled={deleting}
          onClick={confirmDelete}
          aria-label={`Confirm delete scan ${scanId}`}
        >
          {deleting ? <Spinner inline /> : <Icon name="trash" size={compact ? 13 : 14} />}
          {deleting ? "Deleting..." : "Confirm Delete"}
        </button>
        <button
          type="button"
          className={`btn ghost${compact ? " small" : ""}`}
          disabled={deleting}
          onClick={(e) => { e.stopPropagation(); setConfirming(false); }}
        >
          Cancel
        </button>
      </span>
    );
  }

  return (
    <button
      type="button"
      className={`btn danger ghost${compact ? " small" : ""}`}
      disabled={disabled}
      title={disabled ? "Cancel or wait for the scan to finish before deleting" : "Delete scan and its reports"}
      aria-label={`Delete scan ${scanId}`}
      onClick={(e) => { e.stopPropagation(); setConfirming(true); }}
    >
      <Icon name="trash" size={compact ? 13 : 15} />
      {label ? <span>{label}</span> : null}
    </button>
  );
}

/* ---------- Scans List ---------- */
export function ScansList({ filter = {}, onOpen, limit }) {
  const { tick, can, refresh } = useApp();
  const [q, setQ] = useState("");
  const [rows, setRows] = useState(null);
  const [err, setErr] = useState("");
  const [total, setTotal] = useState(0);
  const [activeCount, setActiveCount] = useState(0);
  const [maxConcurrent, setMaxConcurrent] = useState(3);
  const [status, setStatus] = useState(filter.status || "");

  const load = useCallback(() => {
    const p = new URLSearchParams();
    if (status) p.set("status", status);
    if (q.trim()) p.set("q", q.trim());
    api.get("/scans?" + p.toString())
      .then((d) => {
        setRows(d.items);
        setTotal(d.total);
        if (typeof d.active_count === "number") setActiveCount(d.active_count);
        if (typeof d.max_concurrent_scans === "number") setMaxConcurrent(d.max_concurrent_scans);
        setErr("");
      })
      .catch((e) => setErr(errMsg(e)));
  }, [status, q]);

  useEffect(() => { const t = setTimeout(load, 200); return () => clearTimeout(t); }, [load, tick]);
  useEffect(() => {
    if (rows && rows.some((r) => ["running", "queued"].includes(r.status))) {
      const i = setInterval(load, 3000);
      return () => clearInterval(i);
    }
    return undefined;
  }, [rows, load]);

  let list = rows;
  if (list && filter.statuses) list = list.filter((r) => filter.statuses.includes(r.status));
  if (list && limit) list = list.slice(0, limit);

  return (
    <div>
      <div className="row" style={{ marginBottom: 16 }}>
        <div className="search-wrap">
          <span className="search-icon"><Icon name="search" size={16} /></span>
          <input className="input" placeholder="Search by target or name" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search scans" />
        </div>
        {!filter.statuses && (
          <select className="input" style={{ width: 180 }} value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Filter by status">
            <option value="">All statuses</option>
            {["awaiting_approval", "queued", "running", "success", "failed", "cancelled"].map((s) => (
              <option key={s} value={s}>{statusLabel(s)}</option>
            ))}
          </select>
        )}
        <button type="button" className="btn" onClick={load}><Icon name="refresh" size={15} /> Refresh</button>
        <span className="muted tabular">{total} scans</span>
        {maxConcurrent > 0 && (
          <span className={"pill " + (activeCount >= maxConcurrent ? "critical" : "info")} title="Concurrent active scan slots">
            Active: {activeCount}/{maxConcurrent}
          </span>
        )}
      </div>
      <ErrorBox error={err} />
      {!list ? <Spinner /> : list.length === 0 ? (
        <Empty title="No scans found">No assessments match your criteria. Use New scan to launch one.</Empty>
      ) : (
        <div className="table-wrap">
          <table className="t">
            <thead>
              <tr>
                <th>Target</th>
                <th>Type</th>
                <th>Status</th>
                <th>Progress</th>
                <th>Findings</th>
                <th>Risk Score</th>
                <th>Started</th>
                {can("scans:run") && <th style={{ textAlign: "right" }}>Actions</th>}
              </tr>
            </thead>
            <tbody>
              {list.map((s) => {
                const isActive = ["queued", "running"].includes(s.status);
                return (
                <tr key={s.id} className="click" onClick={() => onOpen(s.id)}>
                  <td>
                    <b>{s.name || s.target}</b>
                    {s.name && <div className="faint mono">{s.target}</div>}
                  </td>
                  <td>{cap(s.kind)}</td>
                  <td><StatusPill status={s.status} /></td>
                  <td style={{ minWidth: 120 }}>
                    <Progress value={s.progress} status={s.status} />
                    <span className="faint mono" style={{ fontSize: 11 }}>{s.progress}%</span>
                  </td>
                  <td>{s.status === "success" ? <SevCounts counts={s.finding_counts} /> : <span className="faint">-</span>}</td>
                  <td className="tabular">
                    {s.risk_score !== undefined && s.risk_score !== null ? (
                      <span style={{ fontWeight: 600, color: s.risk_score > 70 ? "var(--critical)" : s.risk_score > 40 ? "var(--high)" : "var(--ok)" }}>
                        {s.risk_score}/100
                      </span>
                    ) : "-"}
                  </td>
                  <td className="muted tabular">{s.started_at ? ago(s.started_at) : "-"}</td>
                  {can("scans:run") && (
                    <td style={{ textAlign: "right" }} onClick={(e) => e.stopPropagation()}>
                      <DeleteScanButton
                        scanId={s.id}
                        compact
                        label="Delete"
                        disabled={isActive}
                        onError={setErr}
                        onDeleted={(deletedId) => {
                          setRows((prev) => (prev ? prev.filter((x) => x.id !== deletedId) : prev));
                          setTotal((t) => Math.max(0, t - 1));
                          refresh();
                        }}
                      />
                    </td>
                  )}
                </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

const PIPELINE_PHASES = [
  { n: 1, title: "Recon & Ports", desc: "Nmap, HTTPX, WhatWeb", min: 0, max: 25 },
  { n: 2, title: "Web Crawling", desc: "Katana, GAU, LinkFinder", min: 25, max: 50 },
  { n: 3, title: "Vuln Exploitation", desc: "Nuclei, SQLMap, Dalfox", min: 50, max: 75 },
  { n: 4, title: "AI Deep Hunter", desc: "Autonomous PoC Verification", min: 75, max: 90 },
  { n: 5, title: "Attack Graph", desc: "Threat Chains & Dossier", min: 90, max: 100 },
];

const ENGINE_PHASE_MAP = [
  { group: "Recon & Surface Discovery", tools: ["Nmap (Ports & OS)", "HTTPX (Web Probing)", "WhatWeb (CMS & Stack)", "Subfinder (Subdomains)"] },
  { group: "Crawling & Secret Audit", tools: ["Katana (Crawler)", "GAU (Archive URLs)", "Arjun (Params)", "LinkFinder (JS Endpoints)", "SecretFinder (Keys & Tokens)"] },
  { group: "Vulnerability & DAST Fuzzing", tools: ["Nuclei (CVEs)", "SQLMap (Injection)", "Dalfox (XSS)", "FFUF (Fuzzing)", "Corsy (CORS)", "JWT_Tool", "IDOR Checker"] },
  { group: "Autonomous AI Verification", tools: ["AI Deep Hunter (Recursive)", "Attack Path Correlator"] },
];

/* ---------- Scan Detail (Multi-Tab Core View) ---------- */
export function ScanDetail({ id, onOpenFinding, onDeleted }) {
  const { user, can, refresh, setScreenContext } = useApp();
  const [scan, setScan] = useState(null);
  const [findings, setFindings] = useState(null);
  const [activeTab, setActiveTab] = useState("overview");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [downloadingPdf, setDownloadingPdf] = useState(false);

  const load = useCallback(async () => {
    try {
      const s = await api.get(`/scans/${id}`);
      setScan(s);
      setErr("");
      if (DONE.includes(s.status)) {
        setFindings(await api.get(`/scans/${id}/findings`));
      }
    } catch (e) {
      setErr(errMsg(e));
    }
  }, [id]);

  useEffect(() => { load(); }, [load]);

  useEffect(() => {
    if (!scan || !DONE.includes(scan.status)) return undefined;
    setScreenContext?.({
      kind: "scan_report",
      scanId: scan.id,
      target: scan.target,
      name: scan.name,
      score: scan.score,
      riskScore: scan.risk_score,
      counts: scan.finding_counts || {},
      findings: Array.isArray(findings) ? findings.slice(0, 12) : [],
      attackChains: scan.attack_chains || [],
      aiAnalysis: scan.ai_analysis || null,
      toolsUsed: scan.tools_used || scan.raw_results?.tools_used || [],
    });
    return () => setScreenContext?.(null);
  }, [scan, findings, setScreenContext]);

  const status = scan && scan.status;
  useEffect(() => {
    if (!status || !["queued", "running"].includes(status)) return undefined;
    let ws; let poll; let closed = false;
    const startPoll = () => { if (!poll && !closed) poll = setInterval(load, 2000); };
    try {
      const proto = window.location.protocol === "https:" ? "wss" : "ws";
      ws = new WebSocket(`${proto}://${window.location.host}/api/ws/scans/${id}`);
      ws.onopen = () => ws.send(JSON.stringify({ token: session.token }));
      ws.onmessage = (m) => {
        const d = JSON.parse(m.data);
        setScan((s) => (s ? { ...s, ...d } : s));
        if (DONE.includes(d.status)) { load(); refresh(); }
      };
      ws.onerror = startPoll;
      ws.onclose = startPoll;
    } catch { startPoll(); }
    return () => { closed = true; clearInterval(poll); if (ws) ws.close(); };
  }, [status, id, load, refresh]);

  async function act(path) {
    setBusy(true); setErr("");
    try { await api.post(`/scans/${id}/${path}`); await load(); refresh(); } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  }

  async function handleDownloadPdf() {
    setDownloadingPdf(true); setErr("");
    try {
      await saveFile(`/scans/${id}/pdf`, `Orion-Executive-Report-${(scan.target || "target").replace(/[^a-zA-Z0-9]/g, "_")}.pdf`);
    } catch (e) {
      setErr("Failed to generate PDF: " + errMsg(e));
    } finally {
      setDownloadingPdf(false);
    }
  }

  if (!scan) return err ? <ErrorBox error={err} /> : <Spinner />;
  const inFlight = ["queued", "running"].includes(scan.status);
  const awaitingApproval = scan.status === "awaiting_approval";
  const hasRiskScore = scan.risk_score !== undefined && scan.risk_score !== null;
  const rawTools = Array.isArray(scan.tools_used) && scan.tools_used.length > 0
    ? scan.tools_used
    : Array.isArray(scan.raw_results?.tools_used) && scan.raw_results.tools_used.length > 0
    ? scan.raw_results.tools_used
    : null;
  const toolGroups = rawTools
    ? [{ group: "Active Scan Engines", tools: rawTools }]
    : ENGINE_PHASE_MAP;
  const totalToolsCount = toolGroups.reduce((acc, g) => acc + g.tools.length, 0);
  const countsMap = scan.finding_counts || {};
  const totalFindingsCount = Array.isArray(findings)
    ? findings.length
    : SEVS.reduce((acc, s) => acc + (countsMap[s] || 0), 0);
  const postureScore = scan.score ?? 100;
  const postureTone = postureScore >= 80 ? "var(--ok)" : postureScore >= 50 ? "var(--medium)" : "var(--critical)";
  const riskVal = scan.risk_score ?? (100 - postureScore);
  const riskTone = riskVal > 70 ? "var(--critical)" : riskVal > 35 ? "var(--high)" : "var(--ok)";

  const reconData = scan.raw_results?.recon || {};
  const tf = reconData.tech_fingerprint || {};
  const cmsInfo = reconData.cms_info || {};
  const detectedTechTags = Array.from(new Set([
    tf.server,
    tf.framework,
    tf.cdn,
    cmsInfo.cms_name ? (cmsInfo.cms_version ? `${cmsInfo.cms_name} ${cmsInfo.cms_version}` : cmsInfo.cms_name) : null,
    ...(Array.isArray(tf.technologies) ? tf.technologies : []),
    ...(Array.isArray(reconData.technologies) ? reconData.technologies : []),
  ].filter(Boolean).map((x) => (typeof x === "string" ? x : x?.name)).filter(Boolean)));

  const roadmapItems = scan.ai_analysis?.top_recommendations?.length
    ? scan.ai_analysis.top_recommendations
    : (Array.isArray(findings) && findings.length > 0
      ? findings.slice(0, 3).map((f) => `${f.title} (${f.asset}${f.port ? `:${f.port}` : ""}) — ${f.remediation || "Restrict exposure and verify patch."} `)
      : ["Maintain continuous scheduled assessments and baseline header verification."]);

  return (
    <div className="stack-md">
      <ErrorBox error={err} />

      <div className="dossier-hero" style={{ padding: 20 }}>
        <div className="spread" style={{ alignItems: "flex-start" }}>
          <div style={{ flex: 1, minWidth: 240 }}>
            <div className="row" style={{ gap: 8, marginBottom: 8 }}>
              <StatusPill status={scan.status} />
              <span className="pill">{cap(scan.kind)} Assessment</span>
              {scan.approved_by && <span className="pill info">Approved by {scan.approved_by}</span>}
            </div>
            <h2 style={{ fontSize: 22, lineHeight: "30px" }}>{scan.name || scan.target}</h2>
            <div className="muted mono" style={{ marginTop: 4 }}>{scan.target}</div>
          </div>

          {DONE.includes(scan.status) && (
            <div className="row" style={{ gap: 16 }}>
              <ScoreRing value={postureScore} size={64} label="POSTURE" tone={postureTone} strokeWidth={5} />
              <ScoreRing value={hasRiskScore ? scan.risk_score : riskVal} size={64} label="RISK" tone={riskTone} strokeWidth={5} />
            </div>
          )}
        </div>

        {(inFlight || awaitingApproval || scan.status === "success") && (
          <div style={{ marginTop: 16 }}>
            <Progress value={scan.progress} status={scan.status} />
            <div className="spread" style={{ fontSize: 12, marginTop: 6 }}>
              <span className="muted">
                {scan.current_step || (awaitingApproval ? "Waiting for approval to begin." : inFlight ? "Executing autonomous pipeline..." : "Assessment completed cleanly.")}
              </span>
              <span className="faint mono">{scan.progress}%</span>
            </div>
          </div>
        )}

        {DONE.includes(scan.status) && (
          <div style={{ marginTop: 14, paddingTop: 14, borderTop: "1px solid var(--border)" }} className="stack-sm">
            <div className="spread">
              <span className="muted" style={{ fontSize: 12 }}>Severity exposure balance</span>
              <SevCounts counts={countsMap} />
            </div>
            <SeverityStackedBar counts={countsMap} />
          </div>
        )}
      </div>

      {scan.error && <div className={scan.status === "failed" ? "err" : "note"}>{scan.error}</div>}

      <div className="row">
        {awaitingApproval && can("scans:run") && (
          <button type="button" className="btn primary" disabled={busy} onClick={() => act("approve")}>
            {busy && <Spinner inline />}Approve plan and start
          </button>
        )}
        {(inFlight || awaitingApproval) && can("scans:cancel") && (
          <button type="button" className="btn danger" disabled={busy} onClick={() => act("cancel")}>
            {busy && <Spinner inline />}Cancel scan
          </button>
        )}
        {DONE.includes(scan.status) && (
          <>
            <button type="button" className="btn primary" disabled={downloadingPdf} onClick={handleDownloadPdf}>
              {downloadingPdf ? <Spinner inline /> : <Icon name="download" size={15} />}
              {downloadingPdf ? "Generating PDF..." : "Export Executive PDF"}
            </button>
            <button type="button" className="btn" onClick={() => viewReport(id).catch((e) => setErr(errMsg(e)))}>
              <Icon name="eye" size={15} /> View HTML Report
            </button>
            <button type="button" className="btn" onClick={() => saveFile(`/reports/${id}/csv`, `orion-findings-${id.slice(0, 8)}.csv`).catch((e) => setErr(errMsg(e)))}>
              <Icon name="download" size={15} /> CSV
            </button>
          </>
        )}
        {!inFlight && can("scans:run") && (
          <DeleteScanButton
            scanId={id}
            label="Delete Scan & Report"
            onError={setErr}
            onDeleted={(deletedId) => {
              refresh();
              onDeleted?.(deletedId);
            }}
          />
        )}
      </div>

      {awaitingApproval ? (
        <div className="note" style={{ marginBottom: 0 }}>
          Plan is staged and ready. Approve above to start execution across target endpoints.
        </div>
      ) : inFlight ? (
        <div className="stack-md">
          <div className="panel subtle">
            <div className="spread" style={{ marginBottom: 16 }}>
              <h3 className="row" style={{ fontSize: 15, color: "var(--accent2)" }}>
                <Icon name="pulse" size={17} /> 5-Phase Execution Pipeline
              </h3>
              <span className="pill ok">
                <span className="status-dot-live" /> Live Execution
              </span>
            </div>

            <div className="phase-grid">
              {PIPELINE_PHASES.map((ph) => {
                const prog = scan.progress || 0;
                const isPassed = prog >= ph.max;
                const isCurrent = !isPassed && prog >= ph.min && prog < ph.max;

                return (
                  <div key={ph.n} className={"phase-card" + (isCurrent ? " active" : isPassed ? " done" : "")}>
                    <div className="spread" style={{ marginBottom: 6 }}>
                      <span style={{ fontSize: 12, fontWeight: 600, color: isCurrent ? "var(--accent2)" : isPassed ? "var(--ok)" : "var(--muted)" }}>
                        {ph.n}. {ph.title}
                      </span>
                      {isPassed && <Icon name="check" size={13} style={{ color: "var(--ok)" }} />}
                      {isCurrent && <span className="status-dot-live" />}
                    </div>
                    <div className="muted" style={{ fontSize: 12 }}>{ph.desc}</div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="panel subtle">
            <div className="row" style={{ marginBottom: 10 }}>
              <Icon name="terminal" size={16} style={{ color: "var(--accent2)" }} />
              <b style={{ fontSize: 14, color: "var(--accent2)" }}>Live Pipeline Telemetry</b>
            </div>
            <div className="terminal-log">
              &gt; {scan.current_step || "Initializing scanners and mapping target surface..."}
            </div>
            <p className="muted" style={{ fontSize: 12, margin: "10px 0 0" }}>
              Full vulnerability dossiers, attack chains, and recon intel will populate automatically once completed and save to Scan Reports.
            </p>
          </div>
        </div>
      ) : (
        <>
          <div className="scan-tabs" role="tablist">
            <button type="button" role="tab" aria-selected={activeTab === "overview"} className={`scan-tab ${activeTab === "overview" ? "active" : ""}`} onClick={() => setActiveTab("overview")}>
              <Icon name="dashboard" size={15} /> 1. Overview &amp; Synthesis
            </button>
            <button type="button" role="tab" aria-selected={activeTab === "findings"} className={`scan-tab ${activeTab === "findings" ? "active" : ""}`} onClick={() => setActiveTab("findings")}>
              <Icon name="findings" size={15} /> 2. Vulnerabilities ({findings ? findings.length : 0})
            </button>
            <button type="button" role="tab" aria-selected={activeTab === "attack_graph"} className={`scan-tab ${activeTab === "attack_graph" ? "active" : ""}`} onClick={() => setActiveTab("attack_graph")}>
              <Icon name="network-graph" size={15} /> 3. Attack Graph &amp; Chains
            </button>
            <button type="button" role="tab" aria-selected={activeTab === "recon"} className={`scan-tab ${activeTab === "recon" ? "active" : ""}`} onClick={() => setActiveTab("recon")}>
              <Icon name="target" size={15} /> 4. Target Recon &amp; Surface Intel
            </button>
          </div>

          {activeTab === "overview" && (
            <div className="overview-grid">
              <div className="stack-md">
                <div className="panel subtle">
                  <div className="spread" style={{ marginBottom: 10 }}>
                    <h3 className="row" style={{ fontSize: 15, color: "var(--accent2)" }}>
                      <Icon name="bot" size={17} /> Executive Synthesis
                    </h3>
                    <span className="pill info">{user?.ai_model || "AI Analyst"}</span>
                  </div>
                  <p style={{ margin: 0, lineHeight: 1.65, fontSize: 13.5, color: "var(--text-secondary)", maxWidth: "68ch" }}>
                    {scan.ai_analysis?.summary || (findings && findings.length > 0
                      ? `Assessment identified ${findings.length} security finding(s) across the target surface. Prioritize critical and high exposure remediation actions in the roadmap below.`
                      : "No high-severity vulnerabilities were detected during this scan.")}
                  </p>
                </div>

                <div className="panel subtle">
                  <h4 style={{ fontSize: 14, marginBottom: 12 }} className="row">
                    <Icon name="shield" size={16} style={{ color: "var(--ok)" }} /> Remediation Priority Roadmap
                  </h4>
                  <div className="roadmap-list">
                    {roadmapItems.map((rec, idx) => (
                      <div key={idx} className="roadmap-item">
                        <span className="roadmap-idx">{String(idx + 1).padStart(2, "0")}</span>
                        <span style={{ fontSize: 13, lineHeight: 1.55, color: "var(--text-secondary)" }}>{rec}</span>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="panel subtle">
                  <div className="spread" style={{ marginBottom: 12 }}>
                    <h4 style={{ fontSize: 14 }}>Executed Pipeline Engines</h4>
                    <span className="muted mono" style={{ fontSize: 11.5 }}>{totalToolsCount} modules</span>
                  </div>
                  <div className={toolGroups.length === 1 ? "engine-groups single" : "engine-groups"}>
                    {toolGroups.map((grp) => (
                      <div key={grp.group} className="engine-group-card">
                        <div className="engine-group-title">{grp.group}</div>
                        <div className="row" style={{ gap: 6 }}>
                          {grp.tools.map((t, i) => (
                            <span key={i} className="pill">
                              <Icon name="check" size={11} style={{ color: "var(--ok)" }} /> {t}
                            </span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                {detectedTechTags.length > 0 && (
                  <div className="panel subtle">
                    <div className="spread" style={{ marginBottom: 10 }}>
                      <h4 style={{ fontSize: 14 }} className="row">
                        <Icon name="server" size={16} style={{ color: "var(--accent2)" }} /> Detected Target Technology Stack
                      </h4>
                      <span className="pill info">{detectedTechTags.length} fingerprinted</span>
                    </div>
                    <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                      {detectedTechTags.map((tech, idx) => (
                        <span key={idx} className="pill">{tech}</span>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              <div className="stack-md">
                <div className="panel subtle">
                  <div className="spread" style={{ marginBottom: 14 }}>
                    <h4 style={{ fontSize: 14 }}>Severity Exposure Breakdown</h4>
                    <button type="button" className="btn small ghost" onClick={() => setActiveTab("findings")}>
                      View all ({totalFindingsCount}) <Icon name="chevron" size={13} />
                    </button>
                  </div>

                  <div className="stack-sm">
                    {SEVS.map((sev) => {
                      const n = countsMap[sev] || 0;
                      const pct = totalFindingsCount ? Math.round((n / totalFindingsCount) * 100) : 0;
                      return (
                        <div key={sev} className="cia-row">
                          <div className="spread" style={{ fontSize: 12.5 }}>
                            <span className="row" style={{ gap: 8 }}>
                              <span className="dot" style={{ background: `var(--${sev})`, marginRight: 0 }} />
                              <b>{cap(sev)}</b>
                            </span>
                            <span className="tabular muted">{n} ({pct}%)</span>
                          </div>
                          <div className="cia-track">
                            <i style={{ width: `${pct}%`, background: `var(--${sev})` }} />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>

                <div className="panel subtle">
                  <h4 style={{ fontSize: 14, marginBottom: 14 }}>Assessment Telemetry</h4>
                  <dl className="kv" style={{ gridTemplateColumns: "120px minmax(0, 1fr)" }}>
                    <dt>Requested by</dt><dd>{scan.created_by}</dd>
                    <dt>Approved by</dt><dd>{scan.approved_by || "-"}</dd>
                    <dt>Started</dt><dd className="tabular">{fmtDate(scan.started_at)}</dd>
                    <dt>Finished</dt><dd className="tabular">{fmtDate(scan.finished_at)}</dd>
                    <dt>Target</dt><dd className="mono">{scan.target}</dd>
                  </dl>
                </div>
              </div>
            </div>
          )}

          {activeTab === "findings" && (
            <div>
              {DONE.includes(scan.status) ? (
                !findings ? <Spinner /> : findings.length === 0 ? (
                  <Empty title="No findings recorded">No vulnerabilities were flagged during this assessment.</Empty>
                ) : (
                  <div className="stack-sm">
                    <p className="muted" style={{ margin: "0 0 8px", fontSize: 13 }}>
                      Select any vulnerability row to open its full technical dossier, HTTP evidence, and remediation patches.
                    </p>
                    <FindingsTable items={findings} onOpen={onOpenFinding} />
                  </div>
                )
              ) : (
                <div className="note">Scan is currently in progress. Findings will populate upon pipeline completion.</div>
              )}
            </div>
          )}

          {activeTab === "attack_graph" && <AttackGraphView scan={scan} findings={findings} />}
          {activeTab === "recon" && <TargetReconIntel scan={scan} findings={findings} />}
        </>
      )}
    </div>
  );
}

/* ---------- Findings Table ---------- */
export function FindingsTable({ items, onOpen }) {
  return (
    <div className="table-wrap">
      <table className="t">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Finding</th>
            <th>CVSS</th>
            <th>Asset</th>
            <th>Tool</th>
            <th>Status</th>
            <th>Last seen</th>
          </tr>
        </thead>
        <tbody>
          {items.map((f) => (
            <tr key={f.id} className="click" onClick={() => onOpen && onOpen(f.id)}>
              <td><SevPill severity={f.severity} /></td>
              <td>
                <b>{f.title}</b>
                {f.cve && <span className="pill" style={{ marginLeft: 8 }}>{f.cve}</span>}
              </td>
              <td><CvssPill score={f.cvss_score ?? (f.severity === "critical" ? 9.8 : f.severity === "high" ? 8.2 : f.severity === "medium" ? 5.5 : 2.5)} /></td>
              <td className="mono">{f.asset}{f.port ? `:${f.port}` : ""}</td>
              <td><span className="pill">{f.tool || "orion"}</span></td>
              <td><StatusPill status={f.status} /></td>
              <td className="muted tabular">{ago(f.last_seen)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function FindingsList({ params = {}, onOpen, filters = true }) {
  const { tick } = useApp();
  const [sev, setSev] = useState(params.severity || "");
  const [st, setSt] = useState(params.status || "");
  const [q, setQ] = useState(params.q || "");
  const [rows, setRows] = useState(null);
  const [err, setErr] = useState("");

  const load = useCallback(() => {
    const p = new URLSearchParams();
    if (params.target_id) p.set("target_id", params.target_id);
    if (sev) p.set("severity", sev);
    if (st) p.set("status", st);
    if (q.trim()) p.set("q", q.trim());
    api.get("/findings?" + p.toString())
      .then((r) => { setRows(params.severities ? r.filter((f) => params.severities.includes(f.severity)) : r); setErr(""); })
      .catch((e) => setErr(errMsg(e)));
  }, [params.target_id, params.severities, sev, st, q]);

  useEffect(() => { const t = setTimeout(load, 200); return () => clearTimeout(t); }, [load, tick]);

  return (
    <div>
      {filters && (
        <div className="stack-sm" style={{ marginBottom: 16 }}>
          <div className="row">
            <div className="search-wrap">
              <span className="search-icon"><Icon name="search" size={16} /></span>
              <input className="input" placeholder="Search findings or assets" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search findings" />
            </div>
            <select className="input" style={{ width: 170 }} value={st} onChange={(e) => setSt(e.target.value)} aria-label="Filter by status">
              <option value="">All statuses</option>
              {["open", "solved", "accepted", "false_positive"].map((s) => <option key={s} value={s}>{statusLabel(s)}</option>)}
            </select>
          </div>
          <div className="chips" role="group" aria-label="Filter by severity">
            <button type="button" className={"chip" + (!sev ? " active" : "")} onClick={() => setSev("")}>All levels</button>
            {SEVS.slice(0, 4).map((s) => (
              <button type="button" key={s} className={"chip" + (sev === s ? " active" : "")} onClick={() => setSev(s)}>
                <span className="dot" style={{ background: `var(--${s})` }} />{cap(s)}
              </button>
            ))}
          </div>
        </div>
      )}
      <ErrorBox error={err} />
      {!rows ? <Spinner /> : rows.length === 0 ? <Empty title="No findings">No vulnerabilities match these filters.</Empty> : <FindingsTable items={rows} onOpen={onOpen} />}
    </div>
  );
}

/* ---------- Alerts & History ---------- */
export function AlertsList({ onOpen, limit = 100 }) {
  const [rows, setRows] = useState(null);
  const [err, setErr] = useState("");
  useEffect(() => { api.get(`/alerts?limit=${limit}`).then(setRows).catch((e) => setErr(errMsg(e))); }, [limit]);
  if (err) return <ErrorBox error={err} />;
  if (!rows) return <Spinner />;
  if (!rows.length) return <Empty title="No alerts">New critical and high findings or failed scans will appear here.</Empty>;
  return (
    <div className="alert-list">
      {rows.map((a) => (
        <button type="button" key={a.id} className="alert" onClick={() => onOpen(a)}>
          <div className="spread" style={{ marginBottom: 4 }}>
            <b>{a.title}</b>
            {a.type === "finding" ? <SevPill severity={a.severity} /> : <StatusPill status="failed" />}
          </div>
          <span>{a.asset} · {ago(a.time)}</span>
        </button>
      ))}
    </div>
  );
}

export function ScoreHistory({ history }) {
  const rows = [...history].reverse().filter((d) => d.score !== null);
  if (!rows.length) return <Empty title="No score history">Security score history appears after your first completed scan.</Empty>;
  return (
    <div className="table-wrap">
      <table className="t">
        <thead><tr><th>Date</th><th>Security score</th><th /></tr></thead>
        <tbody>
          {rows.map((d) => (
            <tr key={d.date}>
              <td className="tabular">{d.date}</td>
              <td className="tabular"><b>{d.score}</b>/100</td>
              <td style={{ width: "50%" }}><Progress value={d.score} status={d.score >= 80 ? "success" : d.score < 50 ? "failed" : ""} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/* ---------- Navigation View Builders ---------- */
export const viewFinding = (id) => ({ title: "Vulnerability Dossier", size: "wide", render: () => <FindingDetail id={id} /> });
export const viewScan = (id) => ({ title: "Scan Intelligence", size: "wide", render: (nav) => <ScanDetail id={id} onOpenFinding={(fid) => nav.push(viewFinding(fid))} /> });
export const viewScans = (title = "Scans", filter = {}) => ({ title, size: "wide", render: (nav) => <ScansList filter={filter} onOpen={(id) => nav.push(viewScan(id))} /> });
export const viewFindings = (title, params) => ({ title, size: "wide", render: (nav) => <FindingsList params={params} onOpen={(id) => nav.push(viewFinding(id))} /> });
export const viewAlerts = () => ({
  title: "Alerts",
  render: (nav) => <AlertsList onOpen={(a) => nav.push(a.type === "finding" ? viewFinding(a.finding_id) : viewScan(a.scan_id))} />,
});
