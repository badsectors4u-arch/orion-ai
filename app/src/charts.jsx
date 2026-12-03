import { SEVS, cap, shortDate } from "./util.js";

/** Circular progress or risk arc gauge using tabular figures. */
export function ScoreRing({
  value = 0,
  max = 100,
  label = "",
  displayValue,
  size = 64,
  tone = "var(--accent2)",
  strokeWidth = 5,
}) {
  const clamped = Math.max(0, Math.min(max, Number(value) || 0));
  const r = (size - strokeWidth) / 2;
  const C = 2 * Math.PI * r;
  const dash = (clamped / Math.max(1, max)) * C;
  const shown = displayValue !== undefined ? displayValue : Math.round(clamped);

  return (
    <div className="score-ring" style={{ width: size, height: size }} title={label ? `${label}: ${shown}` : String(shown)}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} aria-hidden="true">
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--border2)" strokeWidth={strokeWidth} />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={tone}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={`${dash} ${C}`}
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
        />
      </svg>
      <div className="score-ring-center">
        <b className="tabular" style={{ color: tone, fontSize: size >= 70 ? 18 : 14 }}>{shown}</b>
        {label && <span>{label}</span>}
      </div>
    </div>
  );
}

/** Stacked proportional severity strip used inside report headers and library cards. */
export function SeverityStackedBar({ counts }) {
  const sevs = ["critical", "high", "medium", "low"];
  const total = sevs.reduce((acc, s) => acc + (counts?.[s] || 0), 0);
  if (!total) {
    return <div className="sev-stack-bar is-empty" aria-label="No findings across severity tiers" />;
  }
  return (
    <div className="sev-stack-bar" role="img" aria-label={`Severity distribution across ${total} findings`}>
      {sevs.map((s) => {
        const n = counts?.[s] || 0;
        if (!n) return null;
        return (
          <span
            key={s}
            style={{ width: `${(n / total) * 100}%`, background: `var(--${s})` }}
            title={`${cap(s)}: ${n}`}
          />
        );
      })}
    </div>
  );
}

export function LineChart({ data }) {
  const W = 600, H = 310, L = 34, R = 14, T = 14, B = 28;
  const pts = data.map((d, i) => ({ ...d, i })).filter((d) => d.score !== null && d.score !== undefined);
  if (!pts.length) {
    return <div className="empty"><b>No scan history yet</b>Run a scan to start tracking your score.</div>;
  }
  const x = (i) => L + (i / Math.max(1, data.length - 1)) * (W - L - R);
  const y = (v) => T + (1 - v / 100) * (H - T - B);
  const line = pts.map((p, k) => `${k ? "L" : "M"}${x(p.i).toFixed(1)},${y(p.score).toFixed(1)}`).join(" ");
  const area = `${line} L${x(pts[pts.length - 1].i).toFixed(1)},${y(0)} L${x(pts[0].i).toFixed(1)},${y(0)} Z`;
  const last = pts[pts.length - 1];
  const ticks = [0, Math.floor((data.length - 1) / 2), data.length - 1];
  return (
    <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label="Security score over the last 30 days">
      <defs>
        <linearGradient id="scoreFill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="var(--accent2)" stopOpacity=".28" />
          <stop offset="1" stopColor="var(--accent)" stopOpacity="0" />
        </linearGradient>
      </defs>
      {[0, 25, 50, 75, 100].map((v) => (
        <g key={v}>
          <line x1={L} x2={W - R} y1={y(v)} y2={y(v)} stroke="var(--border)" strokeDasharray="3 4" />
          <text x={L - 8} y={y(v) + 4} textAnchor="end" fontSize="10" className="mono" fill="var(--faint)">{v}</text>
        </g>
      ))}
      <path d={area} fill="url(#scoreFill)" />
      <path d={line} fill="none" stroke="var(--accent2)" strokeWidth="2.4" strokeLinejoin="round" />
      <circle cx={x(last.i)} cy={y(last.score)} r="7" fill="var(--accent-soft)" />
      <circle cx={x(last.i)} cy={y(last.score)} r="4" fill="var(--accent2)" stroke="var(--panel)" strokeWidth="2" />
      {ticks.map((i) => (
        <text
          key={i}
          x={x(i)}
          y={H - 6}
          textAnchor={i === 0 ? "start" : i === data.length - 1 ? "end" : "middle"}
          fontSize="10"
          className="mono"
          fill="var(--faint)"
        >
          {shortDate(data[i].date)}
        </text>
      ))}
    </svg>
  );
}

export function Donut({ counts }) {
  const total = SEVS.reduce((a, s) => a + (counts?.[s] || 0), 0);
  const R = 62, C = 2 * Math.PI * R;
  let offset = 0;
  return (
    <div className="row" style={{ gap: 20, alignItems: "center", justifyContent: "center", flexWrap: "wrap" }}>
      <svg viewBox="0 0 160 160" width="160" height="160" role="img" aria-label="Open findings by severity" style={{ flexShrink: 0 }}>
        <circle cx="80" cy="80" r={R} fill="none" stroke="var(--border)" strokeWidth="18" />
        {total > 0 && SEVS.map((s) => {
          const n = counts[s] || 0;
          if (!n) return null;
          const len = (n / total) * C;
          const el = (
            <circle
              key={s}
              cx="80"
              cy="80"
              r={R}
              fill="none"
              stroke={`var(--${s})`}
              strokeWidth="18"
              strokeDasharray={`${Math.max(0, len - 2)} ${C - Math.max(0, len - 2)}`}
              strokeDashoffset={-offset}
              transform="rotate(-90 80 80)"
            />
          );
          offset += len;
          return el;
        })}
        <text x="80" y="77" textAnchor="middle" fontSize="28" fontWeight="600" fill="var(--text)" className="tabular">{total}</text>
        <text x="80" y="97" textAnchor="middle" fontSize="11" fill="var(--muted)">open findings</text>
      </svg>
      <div className="stack-sm" style={{ fontSize: 13, minWidth: 148, flex: "0 1 180px" }}>
        {SEVS.slice(0, 4).map((s) => {
          const count = counts?.[s] || 0;
          const pct = total ? Math.round((count / total) * 100) : 0;
          return (
            <div key={s} className="stack-sm" style={{ gap: 4 }}>
              <div className="spread" style={{ gap: 12 }}>
                <span className="row" style={{ gap: 6 }}><span className="dot" style={{ background: `var(--${s})`, marginRight: 0 }} />{cap(s)}</span>
                <b className="tabular">{count}</b>
              </div>
              <div className="bar" style={{ height: 4, minWidth: 0 }}>
                <i style={{ width: `${pct}%`, background: `var(--${s})` }} />
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
