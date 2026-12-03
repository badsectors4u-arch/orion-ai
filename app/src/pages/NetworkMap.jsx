import { useEffect, useMemo, useState } from "react";
import { api } from "../api.js";
import { Icon } from "../icons.jsx";
import { Empty, ErrorBox, PageHeader, SevCounts, SevPill, Spinner } from "../ui.jsx";
import { ago, cap, errMsg, fmtDate } from "../util.js";
import { AttackGraphView } from "./AttackGraphView.jsx";

const DEVICE_META = {
  router: { label: "Router / Gateway", tier: 0 },
  switch: { label: "Network Switch", tier: 1 },
  server: { label: "Server Host", tier: 1 },
  workstation: { label: "Workstation", tier: 2 },
  printer: { label: "Printer / Appliance", tier: 2 },
  camera: { label: "IP Camera / IoT", tier: 2 },
  network: { label: "Subnet Hub", tier: 0 },
  unknown: { label: "Discovered Host", tier: 2 },
};

const SEV_COLOR = {
  critical: "#E5484D",
  high: "#F97316",
  medium: "#EAB308",
  low: "#5FA8FF",
};

const nodeStroke = (n) => SEV_COLOR[n.worst_severity] || "#06B6D4";

/**
 * Clean 3-tier coordinates with wide horizontal spacing for crisp orthogonal metro bus wiring.
 */
function layoutNodes(nodes) {
  const gateway = nodes.find((n) => n.role === "gateway" || n.virtual || n.type === "router") || nodes[0];
  const tier1 = [];
  const tier2 = [];

  for (const n of nodes) {
    if (gateway && n.id === gateway.id) continue;
    const t = DEVICE_META[n.type]?.tier ?? 2;
    if (t === 1) tier1.push(n);
    else tier2.push(n);
  }

  if (tier1.length === 0 && tier2.length > 3) {
    const split = Math.ceil(tier2.length / 2);
    tier1.push(...tier2.splice(0, split));
  }

  const pos = new Map();
  const W = 1120;

  if (gateway) {
    pos.set(gateway.id, { x: W / 2, y: 112, tier: 0 });
  }

  const placeRow = (list, baseY, stagger = 0, tier = 1) => {
    const count = list.length;
    if (!count) return;
    const usableW = Math.min(920, Math.max(400, count * 195));
    const startX = (W - usableW) / 2;
    list.forEach((n, idx) => {
      const frac = count === 1 ? 0.5 : idx / (count - 1);
      const x = startX + frac * usableW;
      const waveY = count > 4 && idx % 2 === 1 ? stagger : 0;
      pos.set(n.id, { x, y: baseY + waveY, tier });
    });
  };

  if (tier1.length > 0 && tier2.length > 0) {
    placeRow(tier1, 316, 22, 1);
    placeRow(tier2, 540, 26, 2);
  } else if (tier1.length > 0) {
    placeRow(tier1, 390, 30, 1);
  } else if (tier2.length > 0) {
    placeRow(tier2, 390, 30, 2);
  }

  return pos;
}

function portRiskNote(port) {
  const map = {
    21: "FTP cleartext",
    22: "SSH remote shell",
    23: "Telnet unencrypted",
    25: "SMTP mail relay",
    53: "DNS resolver",
    80: "HTTP cleartext web",
    443: "HTTPS TLS endpoint",
    445: "SMB file sharing",
    3306: "MySQL database",
    3389: "RDP remote desktop",
    5432: "PostgreSQL database",
    6379: "Redis key-value store",
    9100: "Raw printer jetdirect",
    554: "RTSP media stream",
  };
  return map[port] || "TCP service";
}

function NetworkSvgStage({ map, sel, onSelect, filter, onFilter, searchQuery, onSearch }) {
  const [zoom, setZoom] = useState(1);

  useEffect(() => {
    setZoom(1);
  }, [map?.cidr]);

  const coords = useMemo(() => layoutNodes(map.nodes || []), [map.nodes]);
  const q = searchQuery.trim().toLowerCase();

  const isHighlighted = (n) => {
    if (filter === "vulnerable" && !(n.open_findings > 0)) return false;
    if (filter === "infra" && !["router", "switch", "server", "network"].includes(n.type)) return false;
    if (filter === "endpoints" && ["router", "switch", "server", "network"].includes(n.type)) return false;
    if (!q) return true;
    return [n.ip, n.label, n.type, n.vendor, n.os, ...(n.ports || []).map(String)]
      .some((v) => String(v || "").toLowerCase().includes(q));
  };

  return (
    <div className="attack-canvas-frame" style={{ position: "relative" }}>
      <div className="map-overlay-top">
        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <span className="map-legend-pill"><span style={{ width: 12, height: 2, background: "#06B6D4", display: "inline-block" }} /> Layer-3 Bus</span>
          <span className="map-legend-pill"><span className="dot" style={{ background: "#E5484D" }} /> critical</span>
          <span className="map-legend-pill"><span className="dot" style={{ background: "#F97316" }} /> high</span>
          <span className="map-legend-pill"><span className="dot" style={{ background: "#EAB308" }} /> medium</span>
          <div className="search-wrap" style={{ minWidth: 190, maxWidth: 230 }}>
            <span className="search-icon"><Icon name="search" size={13} /></span>
            <input
              type="text"
              className="input"
              style={{ height: 30, fontSize: 12 }}
              placeholder="Filter IP / port..."
              value={searchQuery}
              onChange={(e) => onSearch(e.target.value)}
              aria-label="Filter topology nodes"
            />
          </div>
          <div className="chips" style={{ margin: 0 }}>
            {[
              ["all", "All"],
              ["vulnerable", "Vulnerable"],
              ["infra", "Servers"],
              ["endpoints", "Endpoints"],
            ].map(([id, label]) => (
              <button key={id} type="button" className={"chip" + (filter === id ? " active" : "")} onClick={() => onFilter(id)}>
                {label}
              </button>
            ))}
          </div>
        </div>
        <span className="pill info mono" style={{ letterSpacing: "0.06em" }}>
          <Icon name="network-graph" size={13} /> INFRASTRUCTURE MAP
        </span>
      </div>

      <div className="map-zoom-dock" aria-label="Map zoom controls">
        <button type="button" onClick={() => setZoom((z) => Math.min(1.6, +(z + 0.15).toFixed(2)))} aria-label="Zoom in">+</button>
        <button type="button" onClick={() => setZoom((z) => Math.max(0.7, +(z - 0.15).toFixed(2)))} aria-label="Zoom out">-</button>
        <button type="button" onClick={() => setZoom(1)} aria-label="Reset zoom" title="Reset zoom">⛶</button>
      </div>

      <div style={{ transform: `scale(${zoom})`, transformOrigin: "top left", width: `${100 / Math.min(1, zoom)}%` }}>
        <svg className="map-svg" viewBox="0 0 1120 680" role="img" aria-label={`Network topology diagram for ${map.cidr}`}>
          <defs>
            <pattern id="nm-dots" width="24" height="24" patternUnits="userSpaceOnUse">
              <circle cx="2" cy="2" r="0.9" fill="rgba(148, 163, 184, 0.14)" />
            </pattern>
          </defs>

          <rect x="0" y="0" width="1120" height="680" fill="#060A15" />
          <rect x="0" y="0" width="1120" height="680" fill="url(#nm-dots)" />

          {/* Architectural Zone Bands */}
          <line x1="56" y1="216" x2="1064" y2="216" stroke="rgba(148, 163, 184, 0.12)" strokeDasharray="5 6" />
          <line x1="56" y1="436" x2="1064" y2="436" stroke="rgba(148, 163, 184, 0.12)" strokeDasharray="5 6" />
          <text x="64" y="36" fontSize="10" className="mono" fontWeight="700" fill="#64748B">PERIMETER GATEWAY</text>
          <text x="64" y="238" fontSize="10" className="mono" fontWeight="700" fill="#64748B">CORE INFRASTRUCTURE</text>
          <text x="64" y="458" fontSize="10" className="mono" fontWeight="700" fill="#64748B">ENDPOINTS &amp; APPLIANCES</text>

          {/* Orthogonal Metro-Bus Links */}
          {(map.edges || []).map((e, i) => {
            const p1 = coords.get(e.from);
            const p2 = coords.get(e.to);
            if (!p1 || !p2) return null;
            const targetNode = (map.nodes || []).find((n) => n.id === e.to);
            const isSelEdge = sel && (sel.id === e.from || sel.id === e.to);
            const edgeCol = isSelEdge ? "#5FA8FF" : (targetNode?.worst_severity ? SEV_COLOR[targetNode.worst_severity] : "#06B6D4");
            const busY = (p1.y + p2.y) / 2;
            const d = `M ${p1.x} ${p1.y + 34} L ${p1.x} ${busY} L ${p2.x} ${busY} L ${p2.x} ${p2.y - 42}`;
            return (
              <path
                key={i}
                d={d}
                fill="none"
                stroke={edgeCol}
                strokeOpacity={isSelEdge ? 0.95 : 0.48}
                strokeWidth={isSelEdge ? 2.4 : 1.6}
                strokeDasharray="4 4"
              />
            );
          })}

          {/* Sleek Cyber Rectangular Cards (`g.node`) */}
          {(map.nodes || []).map((n) => {
            const p = coords.get(n.id);
            if (!p) return null;
            const picked = sel && sel.id === n.id;
            const activeMatch = isHighlighted(n);
            const stCol = nodeStroke(n);
            const iconKey = n.type === "router" || n.virtual ? "router" : (n.type || "server");
            const pillTxt = n.worst_severity ? n.worst_severity.toUpperCase() : (n.role === "gateway" ? "GATEWAY" : "HOST");
            const pillW = pillTxt.length * 6.5 + 14;

            return (
              <g
                key={n.id}
                className="node"
                transform={`translate(${p.x}, ${p.y})`}
                style={{ opacity: activeMatch ? 1 : 0.24, transition: "opacity 160ms ease" }}
                onClick={() => onSelect(n)}
                tabIndex={0}
                role="button"
                aria-label={`${n.label} (${n.ip || "subnet"})`}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onSelect(n);
                  }
                }}
              >
                <title>{`${n.label} (${n.ip || map.cidr})\nType: ${DEVICE_META[n.type]?.label || n.type}\nPorts: ${(n.ports || []).join(", ") || "none"}`}</title>

                <rect
                  className="ring"
                  x="-78"
                  y="-32"
                  width="156"
                  height="64"
                  rx="10"
                  fill={picked ? "#172544" : "#0D1322"}
                  stroke={picked ? "#5FA8FF" : stCol}
                  strokeWidth={picked ? 2.4 : 1.5}
                />

                {/* Top Floating Badge */}
                <rect x={-pillW / 2} y="-40" width={pillW} height="15" rx="4" fill={stCol} />
                <text x="0" y="-29.5" textAnchor="middle" fontSize="8.5" fontWeight="800" className="mono" fill="#070B17">
                  {pillTxt}
                </text>

                <g transform="translate(-64, -10)" color={stCol}>
                  <Icon name={iconKey} size={18} />
                </g>

                <text x="-38" y="-3" fontSize="11.5" fontWeight="700" fill="#F1F5F9" className="mono">
                  {n.label.length > 16 ? n.label.slice(0, 15) + "…" : n.label}
                </text>
                <text x="-38" y="13" fontSize="10" fill="#94A3B8" className="mono">
                  {(n.ip && n.label !== n.ip) ? n.ip : `${n.ports?.length || 0} open port(s)`}
                </text>

                {n.open_findings > 0 && (
                  <g transform="translate(66, -24)">
                    <circle r="9.5" fill={stCol} stroke="#060A15" strokeWidth="2" />
                    <text y="3.5" textAnchor="middle" fontSize="9.5" fontWeight="700" fill="#FFFFFF">{n.open_findings}</text>
                  </g>
                )}
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}

export default function NetworkMap() {
  const [domain, setDomain] = useState("network"); // network | web
  const [nets, setNets] = useState(null);
  const [webScans, setWebScans] = useState([]);
  const [selectedWebId, setSelectedWebId] = useState("");
  const [webDetail, setWebDetail] = useState(null);
  const [webFindings, setWebFindings] = useState([]);
  const [webLoading, setWebLoading] = useState(false);

  const [scanId, setScanId] = useState(null);
  const [map, setMap] = useState(null);
  const [sel, setSel] = useState(null);
  const [filter, setFilter] = useState("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [err, setErr] = useState("");

  useEffect(() => {
    Promise.all([
      api.get("/network-map"),
      api.get("/scans?limit=50").catch(() => ({ items: [] })),
    ])
      .then(([nData, sData]) => {
        setNets(Array.isArray(nData) ? nData : []);
        const list = (Array.isArray(sData?.items) ? sData.items : Array.isArray(sData) ? sData : [])
          .filter((s) => s.kind === "web" && s.status === "success");
        setWebScans(list);
        if (list.length > 0) setSelectedWebId(list[0].id);
      })
      .catch((e) => setErr(errMsg(e)));
  }, []);

  useEffect(() => {
    if (!scanId) { setMap(null); setSel(null); return; }
    setErr("");
    setFilter("all");
    setSearchQuery("");
    api.get(`/network-map/${scanId}`)
      .then((d) => {
        setMap(d);
        setSel(d.nodes.find((n) => !n.virtual) || d.nodes[0] || null);
      })
      .catch((e) => setErr(errMsg(e)));
  }, [scanId]);

  useEffect(() => {
    if (domain !== "web" || !selectedWebId) return;
    setWebLoading(true);
    setErr("");
    Promise.all([
      api.get(`/scans/${selectedWebId}`),
      api.get(`/scans/${selectedWebId}/findings`).catch(() => []),
    ])
      .then(([sc, fl]) => {
        setWebDetail(sc);
        setWebFindings(Array.isArray(fl) ? fl : []);
      })
      .catch((e) => setErr(errMsg(e)))
      .finally(() => setWebLoading(false));
  }, [domain, selectedWebId]);

  const totalHosts = useMemo(() => (nets || []).reduce((acc, n) => acc + (n.host_count || 0), 0), [nets]);

  if (err) return <ErrorBox error={err} />;
  if (!nets) return <Spinner />;

  if (domain === "network" && scanId) {
    if (!map) return <Spinner />;
    const criticalCount = (map.nodes || []).filter((n) => n.worst_severity === "critical" || n.worst_severity === "high").length;

    return (
      <>
        <PageHeader
          title={`Topology: ${map.cidr}`}
          sub={`${map.nodes.length} mapped node(s) · ${criticalCount} high/critical host(s) · Scanned ${ago(map.scan?.finished_at)}`}
        >
          <button type="button" className="btn small" onClick={() => setScanId(null)}>
            <Icon name="back" size={14} /> All Topologies
          </button>
        </PageHeader>

        <div className="map-wrap">
          <NetworkSvgStage
            map={map}
            sel={sel}
            onSelect={setSel}
            filter={filter}
            onFilter={setFilter}
            searchQuery={searchQuery}
            onSearch={setSearchQuery}
          />

          <div className="panel" style={{ position: "sticky", top: 16 }}>
            {sel ? (
              <>
                <div className="spread" style={{ marginBottom: 10 }}>
                  <span className="pill">{DEVICE_META[sel.type]?.label || cap(sel.type)}</span>
                  {sel.worst_severity ? <SevPill severity={sel.worst_severity} /> : <span className="pill ok">Healthy</span>}
                </div>
                <h2 className="mono" style={{ fontSize: 18, margin: "0 0 2px", wordBreak: "break-all" }}>{sel.label}</h2>
                {sel.ip && sel.ip !== sel.label && <div className="mono muted" style={{ fontSize: 12.5 }}>{sel.ip}</div>}

                <dl className="kv" style={{ marginTop: 14, gridTemplateColumns: "82px minmax(0, 1fr)" }}>
                  <dt>OS Family</dt><dd>{sel.os || "Unidentified"}</dd>
                  <dt>Vendor</dt><dd>{sel.vendor || "Unknown"}</dd>
                  <dt>Role</dt><dd>{sel.role === "gateway" ? "Primary Gateway" : "Subordinate Node"}</dd>
                  <dt>Findings</dt><dd style={{ color: sel.open_findings > 0 ? "var(--critical)" : "var(--ok)", fontWeight: 600 }}>{sel.open_findings} open issue(s)</dd>
                </dl>

                <h3 style={{ marginTop: 18, marginBottom: 8, fontSize: 13 }}>Open TCP Ports</h3>
                {(sel.ports || []).length ? (
                  <div className="stack-sm" style={{ gap: 6 }}>
                    {sel.ports.map((p) => (
                      <div key={p} className="panel subtle spread" style={{ padding: "7px 10px", fontSize: 12 }}>
                        <b className="mono" style={{ color: "var(--accent2)" }}>:{p}/tcp</b>
                        <span className="muted">{portRiskNote(p)}</span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <span className="faint" style={{ fontSize: 12.5 }}>No open TCP ports answered this probe.</span>
                )}
              </>
            ) : (
              <Empty title="Select a Node">Click any host badge inside the diagram to inspect ports and risk findings.</Empty>
            )}
          </div>
        </div>
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Graphical Topology"
        sub="Visual security mapping across discovered infrastructure subnets and web exploitation kill-chains"
      >
        <span className="pill info">AI Metro Topology</span>
      </PageHeader>

      <div className="grid-4" style={{ marginBottom: 18 }}>
        <div className="stat static">
          <div className="label"><span>Mapped Subnets</span><Icon name="network" size={16} /></div>
          <div className="value">{nets.length}</div>
          <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>Infrastructure network topologies</div>
        </div>
        <div className="stat static">
          <div className="label"><span>Discovered Hosts</span><Icon name="server" size={16} /></div>
          <div className="value" style={{ color: "var(--accent2)" }}>{totalHosts}</div>
          <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>Active nodes across all scans</div>
        </div>
        <div className="stat static">
          <div className="label"><span>Web Attack Graphs</span><Icon name="globe" size={16} /></div>
          <div className="value" style={{ color: "var(--ok)" }}>{webScans.length}</div>
          <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>Multi-vector application graphs</div>
        </div>
        <div className="stat static">
          <div className="label"><span>Explorer Mode</span><Icon name="network-graph" size={16} /></div>
          <div className="value" style={{ fontSize: 20 }}>{domain === "network" ? "Layer-3 Mesh" : "AI Attack Chain"}</div>
          <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>Switch canvas mode below</div>
        </div>
      </div>

      <div className="tabs" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={domain === "network"}
          className={domain === "network" ? "active" : ""}
          onClick={() => { setDomain("network"); setScanId(null); }}
        >
          <Icon name="network" size={15} /> Network Infrastructure Maps ({nets.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={domain === "web"}
          className={domain === "web" ? "active" : ""}
          onClick={() => setDomain("web")}
        >
          <Icon name="network-graph" size={15} /> Web &amp; App Attack Topologies ({webScans.length})
        </button>
      </div>

      {domain === "network" && (
        nets.length === 0 ? (
          <Empty title="No Network Subnet Topologies Yet">
            Run a Network Infrastructure scan first — OR switch to <b>Web &amp; App Attack Topologies</b> above to inspect web application attack chains.
          </Empty>
        ) : (
          <div className="tiles">
            {nets.map((n) => (
              <button type="button" key={n.scan_id} className="tile" onClick={() => setScanId(n.scan_id)}>
                <div>
                  <div className="spread" style={{ marginBottom: 8 }}>
                    <span className="pill info">Subnet Topology</span>
                    {n.score != null && <span className="pill ok mono">Score {n.score}/100</span>}
                  </div>
                  <div className="big mono">{n.name || n.target}</div>
                  {n.name && <div className="muted mono" style={{ fontSize: 12, marginTop: 4 }}>{n.target}</div>}
                </div>
                <div style={{ marginTop: 16 }}>
                  <div className="spread" style={{ marginBottom: 8, fontSize: 12.5 }}>
                    <span className="muted">{n.host_count} mapped hosts</span>
                    <span className="faint">{fmtDate(n.finished_at)}</span>
                  </div>
                  <SevCounts counts={n.finding_counts} />
                </div>
              </button>
            ))}
          </div>
        )
      )}

      {domain === "web" && (
        webScans.length === 0 ? (
          <Empty title="No Web Attack Graphs Available">
            Complete a Web &amp; AI Pipeline scan to generate interactive exploitation chains and attack trees here.
          </Empty>
        ) : (
          <div className="stack-md">
            <div className="panel subtle spread" style={{ flexWrap: "wrap", gap: 12 }}>
              <div className="row" style={{ gap: 10, flexWrap: "wrap" }}>
                <b style={{ fontSize: 13 }}>Target Web Assessment:</b>
                <select
                  className="input"
                  style={{ width: 320, maxWidth: "100%" }}
                  value={selectedWebId}
                  onChange={(e) => setSelectedWebId(e.target.value)}
                  aria-label="Select web scan attack topology"
                >
                  {webScans.map((ws) => (
                    <option key={ws.id} value={ws.id}>
                      {ws.name ? `${ws.name} (${ws.target})` : ws.target} — Score {ws.score ?? 0}/100
                    </option>
                  ))}
                </select>
              </div>
              {webDetail && (
                <div className="row" style={{ gap: 8 }}>
                  <SevCounts counts={webDetail.finding_counts} />
                  <span className="faint" style={{ fontSize: 12 }}>Finished {ago(webDetail.finished_at)}</span>
                </div>
              )}
            </div>

            {webLoading ? (
              <Spinner />
            ) : (
              <AttackGraphView scan={webDetail} findings={webFindings} />
            )}
          </div>
        )
      )}
    </>
  );
}
