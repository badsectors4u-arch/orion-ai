import { useEffect, useMemo, useState } from "react";
import { api, saveFile, viewReport } from "../api.js";
import { useApp } from "../context.jsx";
import { Icon } from "../icons.jsx";
import { Empty, ErrorBox, PageHeader, SevCounts, SevPill, Spinner, StatusPill } from "../ui.jsx";
import { DeleteScanButton } from "./shared.jsx";
import { cap, errMsg, fmtDate } from "../util.js";

export default function Reports() {
  const { openReport, can, refresh } = useApp();
  const [rows, setRows] = useState(null);
  const [err, setErr] = useState("");
  const [activeTab, setActiveTab] = useState("library");
  const [search, setSearch] = useState("");
  const [downloadingPdf, setDownloadingPdf] = useState(null);

  const [scanA, setScanA] = useState("");
  const [scanB, setScanB] = useState("");
  const [diffResult, setDiffResult] = useState(null);
  const [diffLoading, setDiffLoading] = useState(false);
  const [diffErr, setDiffErr] = useState("");

  useEffect(() => {
    api.get("/scans?limit=200")
      .then((d) => {
        setRows(d.items.filter((s) => ["success", "failed", "cancelled"].includes(s.status)));
        setErr("");
      })
      .catch((e) => setErr(errMsg(e)));
  }, []);

  const downloadPdf = async (scanId, target) => {
    setDownloadingPdf(scanId);
    setErr("");
    try {
      await saveFile(`/scans/${scanId}/pdf`, `Orion-Executive-Report-${(target || "target").replace(/[^a-zA-Z0-9]/g, "_")}.pdf`);
    } catch (e) {
      setErr("Failed to generate PDF: " + errMsg(e));
    } finally {
      setDownloadingPdf(null);
    }
  };

  const runCompare = async (e) => {
    e && e.preventDefault();
    if (!scanA || !scanB) {
      setDiffErr("Select both a Baseline Scan (Scan A) and a Comparison Scan (Scan B).");
      return;
    }
    if (scanA === scanB) {
      setDiffErr("Select two different scans to compare.");
      return;
    }
    setDiffLoading(true);
    setDiffErr("");
    setDiffResult(null);
    try {
      const data = await api.get(`/scans/compare?scan_a=${encodeURIComponent(scanA)}&scan_b=${encodeURIComponent(scanB)}`);
      setDiffResult(data);
    } catch (exc) {
      setDiffErr(errMsg(exc));
    } finally {
      setDiffLoading(false);
    }
  };

  const filteredRows = useMemo(() => {
    if (!rows) return [];
    const q = search.trim().toLowerCase();
    if (!q) return rows;
    return rows.filter((s) => (s.target || "").toLowerCase().includes(q) || (s.name || "").toLowerCase().includes(q));
  }, [rows, search]);

  const kpis = useMemo(() => {
    const list = rows || [];
    const scored = list.filter((s) => s.score != null);
    const avgScore = scored.length ? Math.round(scored.reduce((a, s) => a + s.score, 0) / scored.length) : 100;
    const totalFindings = list.reduce(
      (acc, s) => acc + ["critical", "high", "medium", "low", "info"].reduce((kAcc, k) => kAcc + (s.finding_counts?.[k] || 0), 0),
      0
    );
    const critHigh = list.reduce((acc, s) => acc + (s.finding_counts?.critical || 0) + (s.finding_counts?.high || 0), 0);
    return { totalScans: list.length, totalFindings, avgScore, critHigh };
  }, [rows]);

  const resolvedList = diffResult?.resolved_vulnerabilities || diffResult?.resolved || [];
  const newList = diffResult?.new_vulnerabilities || diffResult?.new || [];
  const persistentList = diffResult?.persistent_vulnerabilities || diffResult?.persistent || [];

  return (
    <>
      <PageHeader title="Executive Reports & Diff" sub="Boardroom export center (PDF/HTML/CSV), scan-over-scan regression tracking, and compliance alignment">
        <span className="pill ok">PDF · HTML · CSV</span>
      </PageHeader>

      <ErrorBox error={err} />

      <div className="grid-4" style={{ marginBottom: 16 }}>
        <div className="stat static">
          <div className="label"><span>Completed Audits</span><Icon name="reports" size={16} /></div>
          <div className="value">{kpis.totalScans}</div>
          <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>Ready for boardroom export</div>
        </div>
        <div className="stat static">
          <div className="label"><span>Documented Findings</span><Icon name="findings" size={16} /></div>
          <div className="value" style={{ color: "var(--accent2)" }}>{kpis.totalFindings}</div>
          <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>{kpis.critHigh} critical/high exposures</div>
        </div>
        <div className="stat static">
          <div className="label"><span>Average Posture Score</span><Icon name="shield" size={16} /></div>
          <div className="value" style={{ color: kpis.avgScore >= 75 ? "var(--ok)" : "var(--medium)" }}>{kpis.avgScore}/100</div>
          <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>Portfolio baseline health</div>
        </div>
        <div className="stat static">
          <div className="label"><span>Regression Engine</span><Icon name="pulse" size={16} /></div>
          <div className="value" style={{ fontSize: 20 }}>Scan Diff Ready</div>
          <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>Track fixed vs new issues</div>
        </div>
      </div>

      <div className="panel subtle spread" style={{ marginBottom: 16, gap: 12 }}>
        <div className="row" style={{ gap: 10 }}>
          <Icon name="layers" size={18} style={{ color: "var(--accent2)" }} />
          <div style={{ fontSize: 13 }}>
            <b>How this workspace differs from Scan Reports:</b> Use <b>Executive Reports &amp; Diff</b> to download stakeholder PDFs, formatted standalone HTML reports, or compare two scans side-by-side to prove remediation progress to auditors.
          </div>
        </div>
      </div>

      <div className="scan-tabs" role="tablist">
        <button type="button" role="tab" aria-selected={activeTab === "library"} className={`scan-tab ${activeTab === "library" ? "active" : ""}`} onClick={() => setActiveTab("library")}>
          <Icon name="reports" size={15} /> 1. Executive Exports Library
        </button>
        <button type="button" role="tab" aria-selected={activeTab === "diff"} className={`scan-tab ${activeTab === "diff" ? "active" : ""}`} onClick={() => setActiveTab("diff")}>
          <Icon name="pulse" size={15} /> 2. Scan Diff &amp; Regression
        </button>
        <button type="button" role="tab" aria-selected={activeTab === "compliance"} className={`scan-tab ${activeTab === "compliance" ? "active" : ""}`} onClick={() => setActiveTab("compliance")}>
          <Icon name="shield" size={15} /> 3. Compliance Coverage
        </button>
      </div>

      {activeTab === "library" && (
        <div className="panel">
          <div className="spread" style={{ marginBottom: 16, flexWrap: "wrap", gap: 12 }}>
            <div>
              <h2 style={{ fontSize: 16, margin: 0 }}>Completed Assessment Exports</h2>
              <p className="muted" style={{ fontSize: 13, margin: "4px 0 0" }}>
                Every HTML and PDF export dynamically formats findings using the latest executive template — including all past scans.
              </p>
            </div>
            <div className="search-wrap" style={{ minWidth: 240 }}>
              <span className="search-icon"><Icon name="search" size={15} /></span>
              <input
                type="text"
                className="input"
                placeholder="Filter by target or label..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                aria-label="Filter exports"
              />
            </div>
          </div>

          {!rows ? (
            <Spinner />
          ) : filteredRows.length === 0 ? (
            <Empty title="No matching completed scans">Run an assessment or clear your filter to export executive dossiers.</Empty>
          ) : (
            <div className="table-wrap">
              <table className="t">
                <thead>
                  <tr>
                    <th>Target</th>
                    <th>Type</th>
                    <th>Status</th>
                    <th>Findings</th>
                    <th>Posture Score</th>
                    <th>Risk Score</th>
                    <th>Finished</th>
                    <th style={{ textAlign: "right" }}>Actions &amp; Exports</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredRows.map((s) => (
                    <tr key={s.id}>
                      <td>
                        <b>{s.name || s.target}</b>
                        <div className="faint mono">{s.target}</div>
                      </td>
                      <td>{cap(s.kind)}</td>
                      <td><StatusPill status={s.status} /></td>
                      <td><SevCounts counts={s.finding_counts} /></td>
                      <td className="tabular"><b>{s.score ?? 100}</b>/100</td>
                      <td className="tabular">
                        {s.risk_score !== undefined && s.risk_score !== null ? (
                          <span style={{ fontWeight: 600, color: s.risk_score > 70 ? "var(--critical)" : s.risk_score > 30 ? "var(--high)" : "var(--ok)" }}>
                            {s.risk_score}/100
                          </span>
                        ) : "-"}
                      </td>
                      <td className="muted tabular">{fmtDate(s.finished_at)}</td>
                      <td>
                        <div className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
                          <button type="button" className="btn small ghost" onClick={() => openReport?.(s.id)} title="Open interactive web report">
                            Open
                          </button>
                          <button type="button" className="btn small primary" disabled={downloadingPdf === s.id} onClick={() => downloadPdf(s.id, s.target)}>
                            {downloadingPdf === s.id ? <Spinner inline /> : <Icon name="download" size={13} />} PDF
                          </button>
                          <button type="button" className="btn small" onClick={() => viewReport(s.id).catch((e) => setErr(errMsg(e)))}>
                            <Icon name="eye" size={13} /> HTML
                          </button>
                          <button type="button" className="btn small ghost" onClick={() => saveFile(`/reports/${s.id}/csv`, `orion-findings-${s.id.slice(0, 8)}.csv`).catch((e) => setErr(errMsg(e)))}>
                            CSV
                          </button>
                          {can("scans:run") && (
                            <DeleteScanButton
                              scanId={s.id}
                              compact
                              label=""
                              onError={setErr}
                              onDeleted={(deletedId) => {
                                setRows((prev) => (prev ? prev.filter((x) => x.id !== deletedId) : prev));
                                if (scanA === deletedId) { setScanA(""); setDiffResult(null); }
                                if (scanB === deletedId) { setScanB(""); setDiffResult(null); }
                                refresh();
                              }}
                            />
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {activeTab === "diff" && (
        <div className="stack-md">
          <div className="panel subtle">
            <h2 className="row" style={{ fontSize: 16, marginBottom: 6 }}>
              <Icon name="search" size={16} style={{ color: "var(--accent2)" }} /> Scan Diff &amp; Regression Engine
            </h2>
            <p className="muted" style={{ margin: "0 0 16px", fontSize: 13 }}>
              Compare any two scans side-by-side to prove remediation closures, detect persistent weaknesses, and catch newly introduced regressions.
            </p>

            <form onSubmit={runCompare} className="diff-form">
              <div className="field" style={{ marginBottom: 0 }}>
                <label htmlFor="scan-a">Baseline Scan (Scan A)</label>
                <select id="scan-a" className="input" value={scanA} onChange={(e) => setScanA(e.target.value)}>
                  <option value="">Select baseline scan</option>
                  {(rows || []).map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.target} · {s.name || s.id.slice(0, 8)} ({fmtDate(s.finished_at)})
                    </option>
                  ))}
                </select>
              </div>

              <div className="field" style={{ marginBottom: 0 }}>
                <label htmlFor="scan-b">Comparison Scan (Scan B)</label>
                <select id="scan-b" className="input" value={scanB} onChange={(e) => setScanB(e.target.value)}>
                  <option value="">Select follow-up scan</option>
                  {(rows || []).map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.target} · {s.name || s.id.slice(0, 8)} ({fmtDate(s.finished_at)})
                    </option>
                  ))}
                </select>
              </div>

              <button type="submit" className="btn primary" disabled={diffLoading}>
                {diffLoading ? <Spinner inline /> : <Icon name="pulse" size={15} />}
                Compare Scans
              </button>
            </form>

            <div style={{ marginTop: diffErr ? 14 : 0 }}>
              <ErrorBox error={diffErr} />
            </div>
          </div>

          {diffResult && (
            <div className="stack-md">
              <div className="grid-4">
                <div className="stat static">
                  <div className="label">Score Improvement</div>
                  <div className="value" style={{ color: (diffResult.security_score_improvement ?? 0) >= 0 ? "var(--ok)" : "var(--critical)" }}>
                    {(diffResult.security_score_improvement ?? 0) >= 0 ? "+" : ""}{diffResult.security_score_improvement ?? 0}%
                  </div>
                </div>
                <div className="stat static" style={{ borderColor: "rgba(61, 214, 140, 0.35)" }}>
                  <div className="label" style={{ color: "var(--ok)" }}>Resolved</div>
                  <div className="value" style={{ color: "var(--ok)" }}>{resolvedList.length}</div>
                </div>
                <div className="stat static" style={{ borderColor: "rgba(229, 72, 77, 0.35)" }}>
                  <div className="label" style={{ color: "var(--critical)" }}>New Regressions</div>
                  <div className="value" style={{ color: "var(--critical)" }}>{newList.length}</div>
                </div>
                <div className="stat static" style={{ borderColor: "rgba(234, 179, 8, 0.35)" }}>
                  <div className="label" style={{ color: "var(--medium)" }}>Persistent</div>
                  <div className="value" style={{ color: "var(--medium)" }}>{persistentList.length}</div>
                </div>
              </div>

              {resolvedList.length > 0 && (
                <div className="panel subtle">
                  <h4 className="row" style={{ color: "var(--ok)", marginBottom: 12 }}>
                    <Icon name="check-circle" size={16} /> Resolved Vulnerabilities ({resolvedList.length})
                  </h4>
                  <ul style={{ margin: 0, paddingLeft: 20, display: "flex", flexDirection: "column", gap: 6 }}>
                    {resolvedList.map((r, i) => (
                      <li key={i} className="row" style={{ fontSize: 13 }}>
                        <b>{r.title || r}</b>
                        {r.severity && <SevPill severity={r.severity} />}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {newList.length > 0 && (
                <div className="panel subtle">
                  <h4 className="row" style={{ color: "var(--critical)", marginBottom: 12 }}>
                    <Icon name="alert" size={16} /> Newly Introduced Findings ({newList.length})
                  </h4>
                  <ul style={{ margin: 0, paddingLeft: 20, display: "flex", flexDirection: "column", gap: 6 }}>
                    {newList.map((n, i) => (
                      <li key={i} className="row" style={{ fontSize: 13 }}>
                        <b>{n.title || n}</b>
                        {n.severity && <SevPill severity={n.severity} />}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {persistentList.length > 0 && (
                <div className="panel subtle">
                  <h4 className="row" style={{ color: "var(--medium)", marginBottom: 12 }}>
                    <Icon name="clock" size={16} /> Persistent Open Findings ({persistentList.length})
                  </h4>
                  <ul style={{ margin: 0, paddingLeft: 20, display: "flex", flexDirection: "column", gap: 6 }}>
                    {persistentList.map((pItem, i) => (
                      <li key={i} className="row" style={{ fontSize: 13 }}>
                        <b>{pItem.title || pItem}</b>
                        {pItem.severity && <SevPill severity={pItem.severity} />}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {resolvedList.length === 0 && newList.length === 0 && persistentList.length === 0 && (
                <div className="panel subtle">
                  <Empty title="No vulnerability deltas">Both scans recorded identical empty vulnerability sets.</Empty>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {activeTab === "compliance" && (
        <div className="panel subtle">
          <h2 style={{ fontSize: 16, marginBottom: 6 }}>Security Standards &amp; Framework Alignment</h2>
          <p className="muted" style={{ margin: "0 0 16px", fontSize: 13 }}>
            Mapping of Orion assessment evidence across {kpis.totalScans} completed scan(s) against industry security frameworks:
          </p>

          <div className="grid-2" style={{ gap: 14 }}>
            <div className="panel" style={{ background: "var(--bg)" }}>
              <div className="spread" style={{ marginBottom: 8 }}>
                <b>OWASP Top 10 (2021)</b>
                <span className="pill ok">Active Tagging</span>
              </div>
              <p className="muted" style={{ fontSize: 12.5, margin: "0 0 12px" }}>
                Maps A01 (Broken Access Control / IDOR), A02 (Cryptographic Failures / JWT &amp; TLS), A03 (SQLi / XSS), and A05 (Security Misconfiguration / Backups) directly inside every finding dossier.
              </p>
              <div className="row" style={{ fontSize: 12, color: "var(--ok)" }}>
                <Icon name="check" size={14} /> {kpis.totalFindings} findings tagged with CWE/OWASP metadata
              </div>
            </div>

            <div className="panel" style={{ background: "var(--bg)" }}>
              <div className="spread" style={{ marginBottom: 8 }}>
                <b>PCI-DSS v4.0</b>
                <span className="pill info">Req 6.2 &amp; 11.3</span>
              </div>
              <p className="muted" style={{ fontSize: 12.5, margin: "0 0 12px" }}>
                Supports recurring external ASV-style scanning, HTTP evidence capture, CVSS v3.1 scoring, and exportable executive attestation PDFs.
              </p>
              <div className="row" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                <Icon name="check" size={14} /> CVSS 3.1 + Evidence export ready
              </div>
            </div>

            <div className="panel" style={{ background: "var(--bg)" }}>
              <div className="spread" style={{ marginBottom: 8 }}>
                <b>ISO/IEC 27001:2022</b>
                <span className="pill warn">Control A.8.8</span>
              </div>
              <p className="muted" style={{ fontSize: 12.5, margin: "0 0 12px" }}>
                Technical vulnerability management, strict scope authorization boundaries, and immutable action audit logging across all assessments.
              </p>
              <div className="row" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                <Icon name="check" size={14} /> Scope authorization &amp; audit trail verified
              </div>
            </div>

            <div className="panel" style={{ background: "var(--bg)" }}>
              <div className="spread" style={{ marginBottom: 8 }}>
                <b>SOC 2 Type II</b>
                <span className="pill purple">CC7.1 &amp; CC7.2</span>
              </div>
              <p className="muted" style={{ fontSize: 12.5, margin: "0 0 12px" }}>
                Demonstrates continuous perimeter monitoring, remediation regression tracking via Scan Diff, and role-governed change accountability.
              </p>
              <div className="row" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                <Icon name="check" size={14} /> Scan-over-scan regression logs enabled
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
