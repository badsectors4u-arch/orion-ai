import { useCallback, useEffect, useRef, useState } from "react";
import { api, session } from "../api.js";
import { Icon } from "../icons.jsx";
import { ErrorBox, Panel, Progress, SevCounts, Spinner, StatusPill } from "../ui.jsx";
import { fmtDate, fmtDuration } from "../util.js";

const PIPELINE_PHASES = [
  { id: "recon", num: 1, title: "Recon & Surface", desc: "HTTPX, WhatWeb, Subfinder, Nmap" },
  { id: "crawl", num: 2, title: "SPA & JS Discovery", desc: "Katana, OpenAPI, LinkFinder, Arjun" },
  { id: "exploit", num: 3, title: "Active DAST Engines", desc: "Nuclei, SQLMap, Dalfox XSS, IDOR" },
  { id: "hunter", num: 4, title: "AI Deep Hunter", desc: "Autonomous Multi-Vector PoCs" },
  { id: "report", num: 5, title: "Correlation & Graph", desc: "Attack Chains & Scoring" },
];

const TOOL_LABELS = {
  nmap: "Nmap",
  httpx: "HTTPX",
  whatweb: "WhatWeb",
  subfinder: "Subfinder",
  katana: "Katana Crawler",
  gau: "GAU Archive",
  linkfinder: "LinkFinder JS",
  secretfinder: "SecretFinder",
  arjun: "Arjun Params",
  headers: "Headers Analyzer",
  ssl: "SSL/TLS Inspector",
  nuclei: "Nuclei CVEs",
  dalfox: "Dalfox XSS",
  ffuf: "FFUF Fuzzer",
  corsy: "Corsy CORS",
  sqlmap: "SQLMap & SQLi Engine",
  jwt_tool: "JWT Auditor",
  idor: "IDOR Checker",
  ai_deep_hunter: "AI Deep Hunter",
};

/**
 * Dedicated live scan progress & completion summary tracker rendered on the Scans page.
 * Displays ETA telemetry and email completion notifications while running,
 * and shows a concise summary + redirect button to Scan Reports when finished.
 */
export default function ScanProgressView({ id, userEmail = "", onOpenReport, onBack }) {
  const [s, setS] = useState(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [wsLive, setWsLive] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const wsRef = useRef(null);

  const load = useCallback(() => {
    api.get(`/scans/${id}`).then(setS).catch((e) => setErr(e.message));
  }, [id]);

  useEffect(() => {
    load();
  }, [load]);

  // 1-second local clock tick for live elapsed/ETA countdown while scan is active
  const isActive = s && (s.status === "running" || s.status === "queued");
  useEffect(() => {
    if (!isActive) return;
    const t = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(t);
  }, [isActive]);

  // Polling + WebSocket updates while waiting or active
  useEffect(() => {
    if (!s) return;
    if (s.status !== "running" && s.status !== "queued" && s.status !== "awaiting_approval") return;

    const timer = setInterval(load, 2500);
    if ((s.status === "running" || s.status === "queued") && !wsRef.current && session.token) {
      try {
        const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
        const ws = new WebSocket(`${proto}//${window.location.host}/api/ws/scans/${id}`);
        wsRef.current = ws;
        ws.onopen = () => {
          ws.send(JSON.stringify({ token: session.token }));
          setWsLive(true);
        };
        ws.onmessage = (e) => {
          try {
            const msg = JSON.parse(e.data);
            setS((prev) => (prev ? { ...prev, ...msg } : prev));
            if (msg.status === "success" || msg.status === "failed" || msg.status === "cancelled") {
              setWsLive(false);
              load();
            }
          } catch {
            // Ignore malformed WS frames
          }
        };
        ws.onclose = () => {
          setWsLive(false);
          wsRef.current = null;
        };
      } catch {
        // Polling remains active cleanly
      }
    }

    return () => clearInterval(timer);
  }, [s?.status, id, load]);

  useEffect(() => () => {
    if (wsRef.current) {
      try {
        wsRef.current.close();
      } catch {
        // Ignore close error
      }
      wsRef.current = null;
    }
  }, []);

  async function act(path) {
    setBusy(true);
    setErr("");
    try {
      setS(await api.post(`/scans/${id}/${path}`));
    } catch (e) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  }

  if (err && !s) return <ErrorBox error={err} />;
  if (!s) return <Spinner />;

  const active = s.status === "running" || s.status === "queued";
  const terminal = s.status === "success" || s.status === "failed" || s.status === "cancelled";
  const estTotal = s.estimated_seconds || (s.mode === "advanced" ? 270 : s.kind === "network" ? 60 : 120);

  let elapsedSecs = s.elapsed_seconds;
  if (elapsedSecs == null && s.started_at) {
    const endMs = active ? nowMs : (s.finished_at ? new Date(s.finished_at).getTime() : null);
    if (endMs != null) {
      elapsedSecs = Math.max(0, Math.floor((endMs - new Date(s.started_at).getTime()) / 1000));
    }
  }
  let remainingSecs = s.eta_seconds;
  if (active) {
    if (elapsedSecs != null) {
      remainingSecs = Math.max(8, estTotal - elapsedSecs);
    } else if (remainingSecs == null) {
      remainingSecs = estTotal;
    }
  }

  const modeLabel = s.kind === "network" ? "Network Infrastructure" : (s.mode === "advanced" ? "Advanced Deep Audit" : "Web & AI Pipeline");
  const emailTarget = userEmail || "your registered Gmail address";
  const currentPhaseIndex = active ? Math.min(4, Math.floor(((s.progress || 0) / 100) * 5)) : s.status === "success" ? 5 : 0;

  const counts = s.finding_counts || {};
  const totalFindings = ["critical", "high", "medium", "low", "info"].reduce((acc, k) => acc + (counts[k] || 0), 0);

  return (
    <div className="full-page-view">
      <ErrorBox error={err} />

      {/* Progress / Completion Hero */}
      <section className="dossier-hero">
        <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start", gap: 16 }}>
          <div style={{ minWidth: 0, flex: 1 }}>
            <div className="row" style={{ gap: 8, marginBottom: 8 }}>
              <span className="pill">{modeLabel}</span>
              {s.duration_minutes && s.mode === "advanced" && <span className="pill info">{s.duration_minutes}m Aggression</span>}
              {s.credits_cost != null && <span className="pill">{s.credits_cost} Credits</span>}
              <StatusPill status={s.status} />
              {wsLive && active && (
                <span className="pill ok">
                  <span className="status-dot-live" /> Live Stream
                </span>
              )}
            </div>
            <h2 className="mono" style={{ fontSize: 20, margin: 0, wordBreak: "break-all" }}>
              {s.name || s.target}
            </h2>
            {s.name && <div className="muted mono" style={{ fontSize: 12, marginTop: 4 }}>{s.target}</div>}
          </div>

          <div className="row" style={{ gap: 8 }}>
            {s.status === "awaiting_approval" && (
              <>
                <button type="button" className="btn primary small" disabled={busy} onClick={() => act("approve")}>
                  Approve &amp; Start Scan
                </button>
                <button type="button" className="btn danger small" disabled={busy} onClick={() => act("cancel")}>
                  Discard
                </button>
              </>
            )}
            {active && (
              <button type="button" className="btn danger small" disabled={busy} onClick={() => act("cancel")}>
                Cancel Scan
              </button>
            )}
            {terminal && (
              <button
                type="button"
                className="btn primary"
                data-testid="view-report-btn"
                onClick={() => onOpenReport?.(s.id)}
              >
                <Icon name="findings" size={16} />
                View Report
                <Icon name="arrow-right" size={15} />
              </button>
            )}
          </div>
        </div>

        {/* ETA & Timing Strip */}
        <div className="eta-strip" data-testid="scan-eta-strip">
          <div className="eta-cell">
            <span className="faint mono">ESTIMATED DURATION</span>
            <strong className="tabular">{fmtDuration(estTotal)}</strong>
          </div>
          <div className="eta-cell">
            <span className="faint mono">{active ? "EST. REMAINING" : "ELAPSED TIME"}</span>
            <strong className="tabular" style={{ color: active ? "var(--accent2)" : "var(--text)" }}>
              {active ? `~${fmtDuration(remainingSecs)}` : fmtDuration(elapsedSecs)}
            </strong>
          </div>
          <div className="eta-cell">
            <span className="faint mono">STARTED</span>
            <strong>{fmtDate(s.started_at || s.created_at)}</strong>
          </div>
          <div className="eta-cell">
            <span className="faint mono">{terminal ? "COMPLETED AT" : "INITIATED BY"}</span>
            <strong>{terminal ? fmtDate(s.finished_at) : s.created_by || "-"}</strong>
          </div>
        </div>

        {active && (
          <div style={{ marginTop: 18 }}>
            <div className="row" style={{ justifyContent: "space-between", marginBottom: 6 }}>
              <span className="muted" style={{ fontSize: 13 }}>{s.current_step || "Initializing scan pipeline..."}</span>
              <span className="mono tabular" style={{ fontSize: 13, fontWeight: 600 }}>{s.progress || 0}%</span>
            </div>
            <Progress value={s.progress} status={s.status} />
          </div>
        )}
      </section>

      {/* Email Notification Callout */}
      <div className="email-notice-banner" data-testid="scan-email-notice">
        <div className="email-notice-icon">
          <Icon name="mail" size={18} />
        </div>
        <div style={{ flex: 1, minWidth: 0 }}>
          <strong>
            {terminal
              ? "Completion Notification Dispatched"
              : "Automatic Gmail Notification Enabled"}
          </strong>
          <div className="muted" style={{ fontSize: 13, marginTop: 2 }}>
            {terminal
              ? `A summary notification for this finished assessment was emailed to ${emailTarget}.`
              : `You do not need to wait on this page. As soon as this scan finishes, a completion notification with findings summary and report link will be sent to ${emailTarget}.`}
          </div>
        </div>
      </div>

      {/* Live 5-Phase Execution Progress (In-Flight Only) */}
      {(active || s.status === "awaiting_approval") && (
        <Panel
          title="Execution Progress & Pipeline Stages"
          sub={
            s.status === "awaiting_approval"
              ? "Review the authorized assessment plan below and approve to launch the scanner"
              : "Live engine execution telemetry — full vulnerability report opens in Scan Reports upon completion"
          }
        >
          <div className="phase-grid" style={{ marginBottom: 18 }}>
            {PIPELINE_PHASES.map((ph, idx) => {
              const state = s.status === "awaiting_approval" ? "" : idx < currentPhaseIndex ? "done" : idx === currentPhaseIndex ? "active" : "";
              return (
                <div key={ph.id} className={"phase-card " + state}>
                  <div className="row" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                    <span className="mono" style={{ fontSize: 11, color: "var(--muted)" }}>PHASE 0{ph.num}</span>
                    {state === "done" ? (
                      <Icon name="check-circle" size={15} style={{ color: "var(--ok)" }} />
                    ) : state === "active" ? (
                      <Spinner inline />
                    ) : (
                      <Icon name="clock" size={14} style={{ color: "var(--faint)" }} />
                    )}
                  </div>
                  <div style={{ fontWeight: 600, fontSize: 13, color: "var(--text)" }}>{ph.title}</div>
                  <div className="muted" style={{ fontSize: 11.5, marginTop: 4 }}>{ph.desc}</div>
                </div>
              );
            })}
          </div>

          <div className="terminal-log" style={{ marginBottom: 16 }}>
            <span style={{ color: "var(--ok)" }}>$ orion-pipeline </span>
            <span style={{ color: "var(--muted)" }}>[{s.kind.toUpperCase()} / {s.mode || "standard"}] </span>
            {s.current_step || (s.status === "awaiting_approval" ? "Waiting for operator approval..." : "Running...")}
            {s.status === "queued" && " (waiting for scanner worker slot)"}
          </div>

          {(s.plan?.steps || []).length > 0 && (
            <div className="table-wrap">
              <table className="t" style={{ minWidth: 420 }}>
                <thead>
                  <tr><th>Stage ID</th><th>Engine</th><th>Planned Operation</th></tr>
                </thead>
                <tbody>
                  {(s.plan?.steps || []).map((st) => (
                    <tr key={st.id}>
                      <td className="mono" style={{ fontSize: 12 }}>{st.id}</td>
                      <td><span className="pill">{st.tool}</span></td>
                      <td className="muted">{st.description}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      {/* Terminal Completion Summary Only (Redirects to Scan Reports for Full Report) */}
      {terminal && (
        <section className="panel completion-card" data-testid="scan-completion-card">
          <div className="panel-head">
            <div>
              <span className="panel-title" style={{ cursor: "default" }}>
                {s.status === "success" ? "Assessment Finished — Report Ready" : `Assessment ${s.status === "failed" ? "Failed" : "Cancelled"}`}
              </span>
              <div className="panel-sub">
                This workspace tracks execution progress only. Open Scan Reports to inspect full findings, attack graphs, and code fixes.
              </div>
            </div>
            {s.score != null && (
              <div className="pill info mono">Posture Score: {s.score}/100</div>
            )}
          </div>

          <div className="grid-4" style={{ marginBottom: 16 }}>
            <div className="stat static">
              <div className="label"><span>Final Status</span><Icon name={s.status === "success" ? "check-circle" : "alert"} size={15} /></div>
              <div className="value" style={{ fontSize: 22 }}><StatusPill status={s.status} /></div>
            </div>
            <div className="stat static">
              <div className="label"><span>Findings Identified</span><Icon name="findings" size={15} /></div>
              <div className="value">{totalFindings}</div>
            </div>
            <div className="stat static">
              <div className="label"><span>Total Duration</span><Icon name="clock" size={15} /></div>
              <div className="value" style={{ fontSize: 22 }}>{fmtDuration(elapsedSecs)}</div>
            </div>
            <div className="stat static">
              <div className="label"><span>Risk Score</span><Icon name="shield" size={15} /></div>
              <div className="value" style={{ fontSize: 22 }}>{s.score != null ? `${s.score}/100` : "N/A"}</div>
            </div>
          </div>

          <div className="completion-notes">
            <div className="row" style={{ justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8, marginBottom: 10 }}>
              <strong style={{ fontSize: 13 }}>Severity Summary &amp; Notes</strong>
              <SevCounts counts={counts} />
            </div>
            <p className="body-secondary" style={{ margin: 0 }}>
              {s.error
                ? s.error
                : s.ai_analysis?.summary
                  ? s.ai_analysis.summary
                  : s.status === "success"
                    ? `Assessment completed across ${totalFindings} persisted finding(s) in ${fmtDuration(elapsedSecs)}. Proceed to Scan Reports for complete payloads, attack graphs, and PDF export.`
                    : "This assessment did not run to completion."}
            </p>
            {(s.raw_results?.tools_used || []).length > 0 && (
              <div className="row" style={{ gap: 6, marginTop: 12, flexWrap: "wrap" }}>
                <span className="faint mono" style={{ fontSize: 11 }}>ENGINES EXECUTED:</span>
                {s.raw_results.tools_used.map((t) => (
                  <span key={t} className="pill">{TOOL_LABELS[t] || t}</span>
                ))}
              </div>
            )}
          </div>

          <div className="row" style={{ justifyContent: "space-between", marginTop: 20, gap: 12, flexWrap: "wrap" }}>
            <button type="button" className="btn ghost" onClick={onBack}>
              <Icon name="back" size={15} /> Back to All Scans
            </button>
            <button
              type="button"
              className="btn primary"
              data-testid="open-scan-reports-btn"
              onClick={() => onOpenReport?.(s.id)}
            >
              <Icon name="findings" size={16} />
              Open Full Report in Scan Reports
              <Icon name="arrow-right" size={16} />
            </button>
          </div>
        </section>
      )}
    </div>
  );
}
