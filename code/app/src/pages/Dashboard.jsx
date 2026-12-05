import { useCallback, useEffect, useState } from "react";
import { api } from "../api.js";
import { useApp } from "../context.jsx";
import { Icon } from "../icons.jsx";
import { Donut, LineChart, SeverityStackedBar } from "../charts.jsx";
import { Empty, ErrorBox, PageHeader, Panel, Progress, SevPill, Spinner, StatusPill } from "../ui.jsx";
import { HorizontalBarList, ScanActivityChart } from "../components/DashboardAnalytics.jsx";
import { Navigator, ScoreHistory, viewFinding, viewFindings, viewScan } from "./shared.jsx";
import { ago, cap, errMsg, fmtDuration } from "../util.js";

const viewScore = (history) => ({ title: "Security score history (last 30 days)", render: () => <ScoreHistory history={history} /> });
const viewAgents = (n) => ({
  title: "Scanner agents",
  size: "narrow",
  render: () => (
    <div className="stack-md">
      <div className="stat static">
        <div className="label">Active agents</div>
        <div className="value">{n}</div>
      </div>
      {n > 0 ? (
        <p className="muted" style={{ margin: 0 }}>{n} scanner agent{n === 1 ? " is" : "s are"} connected and ready to execute approved scans.</p>
      ) : (
        <div className="note" style={{ marginBottom: 0 }}>
          No scanner agent is currently connected. Approved scans wait in queue until an agent starts.
        </div>
      )}
    </div>
  ),
});

function Stat({ label, value, suffix, hint, icon, tone, onClick }) {
  return (
    <button type="button" className="stat" onClick={onClick}>
      <div className="label">
        <span>{label}</span>
        <Icon name={icon} size={16} />
      </div>
      <div className="value" style={tone ? { color: tone } : undefined}>
        {value}
        {suffix && <small> {suffix}</small>}
      </div>
      {hint && <div className="muted" style={{ fontSize: 12, marginTop: 6 }}>{hint}</div>}
    </button>
  );
}

export default function Dashboard() {
  const { user, tick, can, openNewScan, go, openScan, openReport } = useApp();
  const [d, setD] = useState(null);
  const [err, setErr] = useState("");
  const [win, setWin] = useState(null);
  const load = useCallback(() => api.get("/dashboard").then((x) => { setD(x); setErr(""); }).catch((e) => setErr(errMsg(e))), []);
  const busy = !!d && d.running_scans > 0;
  useEffect(() => { load(); }, [load, tick]);
  useEffect(() => { const i = setInterval(load, busy ? 4000 : 20000); return () => clearInterval(i); }, [load, busy]);

  const open = (root, initial) => setWin({ root, initial });
  const scoreTone = d && (d.security_score >= 80 ? "var(--ok)" : d.security_score >= 50 ? "var(--medium)" : "var(--critical)");
  const aiModelLabel = user?.ai_model || "deepseek/deepseek-v4.1-flash";

  const statusCounts = d?.findings_by_status || { open: d?.open_findings || 0, solved: 0, accepted: 0, false_positive: 0 };
  const resolvedCount = (statusCounts.solved || 0) + (statusCounts.accepted || 0) + (statusCounts.false_positive || 0);
  const totalTrackedFindings = (statusCounts.open || 0) + resolvedCount;
  const scanStats = d?.scan_stats || { total: 0, success: 0, failed: 0, running: d?.running_scans || 0, avg_duration_seconds: 0, web: 0, network: 0 };
  const assetsSummary = d?.assets_summary || { total_assets: 0, authorized_targets: 0, web_targets: 0, network_targets: 0 };
  const toolBars = (d?.tool_coverage || []).map((item, idx) => ({
    label: item.tool,
    value: item.count,
    display: `${item.count} open`,
    color: idx === 0 ? "var(--critical)" : idx === 1 ? "var(--high)" : idx === 2 ? "var(--accent2)" : "var(--accent)",
  }));

  return (
    <>
      <PageHeader title="Dashboard" sub="Security posture telemetry, engine detections, asset risk exposure, and scan analytics">
        {can("scans:run") && (
          <button type="button" className="btn primary hide-mobile" onClick={openNewScan}>
            <Icon name="plus" size={16} /> New scan
          </button>
        )}
      </PageHeader>

      <ErrorBox error={err ? `Could not load dashboard: ${err}` : ""} />

      {!d ? (err ? null : <Spinner />) : (
        <div className="stack-md">
          <section className="pipeline-banner" style={{ marginBottom: 0 }}>
            <div className="spread">
              <div className="row" style={{ gap: 12 }}>
                <div className="pipeline-badge-icon">
                  <Icon name="shield" size={20} />
                </div>
                <div>
                  <div className="row" style={{ gap: 8 }}>
                    <b style={{ fontSize: 15 }}>Orion Autonomous Assessment Pipeline</b>
                    <span className="pill ok">
                      <span className="status-dot-live" /> {aiModelLabel}
                    </span>
                  </div>
                  <div className="muted" style={{ fontSize: 13, marginTop: 2 }}>
                    Coordinates Nmap, Katana, Nuclei, SQLMap, Dalfox, IDOR Checker, and AI Deep Hunter across 5 execution phases.
                  </div>
                </div>
              </div>
              <div className="row">
                <button type="button" className="btn small" onClick={() => go("scans")}>
                  <Icon name="scans" size={14} /> Scan Progress
                </button>
                <button type="button" className="btn small" onClick={() => go("findings")}>
                  <Icon name="reports" size={14} /> Scan Reports
                </button>
                <button type="button" className="btn small" onClick={() => go("threats")}>
                  <Icon name="skull" size={14} /> Threat Intel
                </button>
                <button type="button" className="btn small" onClick={() => go("reports")}>
                  <Icon name="layers" size={14} /> Scan Diff
                </button>
              </div>
            </div>
          </section>

          {!d.has_scans && (
            <div className="banner">
              No scans recorded yet. {can("scans:run") ? "Launch a network or web assessment to begin tracking security posture." : "An Admin or Security Analyst can launch the first scan."}
            </div>
          )}

          {/* Row 1: 6 Core SOC KPI Tiles */}
          <div className="grid-6" data-testid="dashboard-kpis" style={{ marginBottom: 0 }}>
            <Stat
              label="Security score"
              value={d.security_score}
              suffix="/ 100"
              hint={d.has_scans ? "Calculated from open severity risk" : "No findings yet"}
              icon="shield"
              tone={d.has_scans ? scoreTone : undefined}
              onClick={() => open(viewScore(d.score_history))}
            />
            <Stat
              label="Open findings"
              value={d.open_findings}
              hint={`${d.critical_high} critical & high`}
              icon="findings"
              tone={d.critical_high ? "var(--critical)" : undefined}
              onClick={() => open(viewFindings("Open findings", { status: "open" }))}
            />
            <Stat
              label="Remediation rate"
              value={`${d.remediation_rate ?? 0}%`}
              hint={`${resolvedCount} solved/accepted of ${totalTrackedFindings}`}
              icon="check-circle"
              tone={(d.remediation_rate || 0) >= 60 ? "var(--ok)" : undefined}
              onClick={() => open(viewFindings("Resolved findings", { status: "solved" }))}
            />
            <Stat
              label="Running scans"
              value={d.running_scans}
              hint={`${d.active_agents} online agent${d.active_agents === 1 ? "" : "s"}`}
              icon="pulse"
              onClick={() => go("scans")}
            />
            <Stat
              label="Authorized targets"
              value={assetsSummary.authorized_targets}
              hint={`${assetsSummary.web_targets} web · ${assetsSummary.network_targets} network`}
              icon="target"
              onClick={() => go("assets")}
            />
            <Stat
              label="Tracked assets"
              value={assetsSummary.total_assets}
              hint={scanStats.avg_duration_seconds ? `Avg scan: ${fmtDuration(scanStats.avg_duration_seconds)}` : `${scanStats.total} total scans`}
              icon="server"
              onClick={() => go("map")}
            />
          </div>

          {/* Row 2: Posture Trend & Exposure + Triage Status Breakdown */}
          <div className="charts">
            <Panel title="Security posture trend" sub="30-day rolling score history" onTitle={() => open(viewScore(d.score_history))}>
              <LineChart data={d.score_history} />
            </Panel>
            <Panel title="Risk exposure & triage" sub="Open severity distribution and remediation status" onTitle={() => open(viewFindings("Open findings", { status: "open" }))}>
              <Donut counts={d.distribution} />
              <div className="triage-strip">
                <div className="triage-chip">
                  <span className="muted">Open</span>
                  <b className="tabular">{statusCounts.open || 0}</b>
                </div>
                <div className="triage-chip">
                  <span className="muted">Solved</span>
                  <b className="tabular" style={{ color: "var(--ok)" }}>{statusCounts.solved || 0}</b>
                </div>
                <div className="triage-chip">
                  <span className="muted">Accepted</span>
                  <b className="tabular" style={{ color: "var(--medium)" }}>{statusCounts.accepted || 0}</b>
                </div>
                <div className="triage-chip">
                  <span className="muted">False Pos.</span>
                  <b className="tabular">{statusCounts.false_positive || 0}</b>
                </div>
              </div>
            </Panel>
          </div>

          {/* Row 3: 14-Day Activity Telemetry & Engine Detection Breakdown */}
          <div className="grid-2">
            <Panel
              title="14-Day scan activity & detections"
              sub={`${scanStats.success} succeeded · ${scanStats.failed} failed · ${scanStats.total} total runs`}
              onTitle={() => go("scans")}
            >
              <ScanActivityChart data={d.scan_volume || []} />
            </Panel>
            <Panel
              title="Detections by engine"
              sub={`Coverage across ${scanStats.web || 0} web and ${scanStats.network || 0} network assessments`}
              onTitle={() => go("findings")}
            >
              <HorizontalBarList
                items={toolBars}
                emptyTitle="No open engine detections"
                emptyBody="Scanner tool breakdowns populate as assessments discover open findings."
              />
            </Panel>
          </div>

          {/* Row 4: Highest Risk Assets & Latest Open Findings */}
          <div className="grid-2">
            <Panel title="Highest risk assets" sub="Top exposed targets prioritized by critical & high severity weight" onTitle={() => go("findings")}>
              {!(d.top_risky_assets || []).length ? (
                <Empty title="No exposed assets">All monitored assets currently show zero open findings.</Empty>
              ) : (
                <div className="alert-list">
                  {d.top_risky_assets.map((asset) => (
                    <button
                      type="button"
                      key={asset.asset}
                      className="alert"
                      onClick={() => open(viewFindings(`Findings on ${asset.asset}`, asset.target_id ? { target_id: asset.target_id, status: "open" } : { q: asset.asset, status: "open" }))}
                    >
                      <div className="spread" style={{ marginBottom: 4 }}>
                        <b className="mono">{asset.asset}</b>
                        <span className="pill">{asset.open_count} open</span>
                      </div>
                      <SeverityStackedBar counts={asset} />
                    </button>
                  ))}
                </div>
              )}
            </Panel>

            <Panel title="Latest open findings" sub="Most recently discovered vulnerabilities across authorized targets" onTitle={() => open(viewFindings("Open findings", { status: "open" }))}>
              {!(d.recent_findings || []).length ? (
                <Empty title="No open vulnerabilities">Launch an assessment to populate live vulnerability highlights.</Empty>
              ) : (
                <div className="alert-list">
                  {d.recent_findings.map((f) => (
                    <button
                      type="button"
                      key={f.id}
                      className="alert"
                      onClick={() => open(viewFindings("Open findings", { status: "open" }), [viewFinding(f.id)])}
                    >
                      <div className="spread" style={{ marginBottom: 4, gap: 8 }}>
                        <b style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{f.title}</b>
                        <SevPill severity={f.severity} />
                      </div>
                      <div className="row" style={{ justifyContent: "space-between", fontSize: 12 }}>
                        <span className="mono muted">{f.asset} · {f.tool}</span>
                        <span className="faint tabular">{ago(f.first_seen)}</span>
                      </div>
                    </button>
                  ))}
                </div>
              )}
            </Panel>
          </div>

          {/* Row 5: Full-Width Recent Assessments Table */}
          <Panel title="Recent scans" sub="Latest security assessments — track active runs in Scans or open reports in Scan Reports" onTitle={() => go("scans")}>
            {d.recent_scans.length === 0 ? (
              <Empty title="No scans yet">Your latest scans will appear here once executed.</Empty>
            ) : (
              <div className="table-wrap">
                <table className="t">
                  <thead>
                    <tr>
                      <th>Target</th>
                      <th>Profile</th>
                      <th>Status</th>
                      <th>Progress</th>
                      <th>Duration</th>
                      <th>Score</th>
                      <th>Updated</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {d.recent_scans.map((s) => {
                      const isDone = s.status === "success" || s.status === "failed" || s.status === "cancelled";
                      return (
                        <tr
                          key={s.id}
                          className="click"
                          onClick={() => (isDone ? openReport(s.id) : openScan(s.id))}
                        >
                          <td><b>{s.name || s.target}</b>{s.name && <div className="faint mono" style={{ fontSize: 11.5 }}>{s.target}</div>}</td>
                          <td>
                            <span className="pill">{cap(s.kind)}{s.mode === "advanced" ? " · Deep" : ""}</span>
                          </td>
                          <td><StatusPill status={s.status} /></td>
                          <td style={{ minWidth: 120 }}>
                            <Progress value={s.progress} status={s.status} />
                            <span className="faint mono" style={{ fontSize: 11 }}>{s.progress}%</span>
                          </td>
                          <td className="muted tabular">{fmtDuration(s.elapsed_seconds ?? s.estimated_seconds)}</td>
                          <td className="tabular">{s.score ?? "-"}</td>
                          <td className="muted tabular">{ago(s.finished_at || s.started_at || s.created_at)}</td>
                          <td>
                            <button
                              type="button"
                              className="btn ghost small"
                              onClick={(e) => {
                                e.stopPropagation();
                                isDone ? openReport(s.id) : openScan(s.id);
                              }}
                            >
                              {isDone ? "View Report" : "Track"}
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>
      )}

      {win && <Navigator key={win.root.title} root={win.root} initial={win.initial} onClose={() => setWin(null)} />}
    </>
  );
}
