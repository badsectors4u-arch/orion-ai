import { shortDate } from "../util.js";

/**
 * 14-day assessment volume and detections bar visualization backed by `dashboard.scan_volume`.
 */
export function ScanActivityChart({ data = [] }) {
  if (!data.length || data.every((d) => !d.scans && !d.findings)) {
    return <div className="empty"><b>No recent activity</b>Run an assessment to track daily scan throughput and discovery volume.</div>;
  }

  const maxScans = Math.max(1, ...data.map((d) => d.scans || 0));
  const maxFindings = Math.max(1, ...data.map((d) => d.findings || 0));

  return (
    <div className="activity-chart-wrap">
      <div className="activity-bars" role="img" aria-label="14-day scan activity and findings bar chart">
        {data.map((d) => {
          const scanH = Math.max(d.scans ? 14 : 4, Math.round(((d.scans || 0) / maxScans) * 100));
          const findH = Math.max(d.findings ? 10 : 0, Math.round(((d.findings || 0) / maxFindings) * 100));
          return (
            <div key={d.date} className="activity-col" title={`${d.date}: ${d.scans} scan(s), ${d.findings} finding(s)`}>
              <div className="activity-bar-pair">
                <span className="activity-bar scans" style={{ height: `${scanH}%` }} />
                {findH > 0 && <span className="activity-bar findings" style={{ height: `${findH}%` }} />}
              </div>
              <span className="activity-lbl mono">{shortDate(d.date).slice(3)}</span>
            </div>
          );
        })}
      </div>
      <div className="activity-legend">
        <span><i className="legend-swatch scans" /> Assessments</span>
        <span><i className="legend-swatch findings" /> Detections</span>
      </div>
    </div>
  );
}

/**
 * Horizontal comparative progress bars for engine coverage or remediation distribution.
 */
export function HorizontalBarList({ items = [], emptyTitle = "No telemetry yet", emptyBody = "Telemetry will populate after your first scan." }) {
  if (!items.length) {
    return <div className="empty"><b>{emptyTitle}</b>{emptyBody}</div>;
  }
  const maxVal = Math.max(1, ...items.map((x) => x.value || 0));
  return (
    <div className="hbar-list">
      {items.map((item) => {
        const pct = Math.max(4, Math.round(((item.value || 0) / maxVal) * 100));
        return (
          <div key={item.label} className="hbar-item">
            <div className="hbar-meta">
              <span className="hbar-name">{item.label}</span>
              <span className="mono tabular muted">{item.display ?? item.value}</span>
            </div>
            <div className="hbar-track">
              <div
                className="hbar-fill"
                style={{ width: `${pct}%`, background: item.color || "var(--accent)" }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}
