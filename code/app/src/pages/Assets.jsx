import { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "../api.js";
import { useApp } from "../context.jsx";
import { Icon } from "../icons.jsx";
import { Empty, ErrorBox, Field, Floating, PageHeader, Spinner, StatusPill } from "../ui.jsx";
import { cap, errMsg, fmtDate, ago } from "../util.js";

const TYPES = ["router", "switch", "server", "workstation", "printer", "camera", "unknown"];
const STATEMENT = "I confirm that I am authorized to perform security testing on this target and that its owner permits it.";

function AssetsTable({ rows, err, q, setQ, type, setType }) {
  return (
    <div>
      <div className="spread" style={{ marginBottom: 14, gap: 12, flexWrap: "wrap" }}>
        <p className="muted" style={{ margin: 0, fontSize: 13 }}>
          Hosts, open TCP ports, and OS/vendor fingerprints automatically cataloged during network assessments.
        </p>
        <div className="row" style={{ gap: 10, flexWrap: "wrap" }}>
          <div className="search-wrap" style={{ minWidth: 230 }}>
            <span className="search-icon"><Icon name="search" size={15} /></span>
            <input className="input" placeholder="Search by IP, name or vendor..." value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search assets" />
          </div>
          <select className="input" style={{ width: 175 }} value={type} onChange={(e) => setType(e.target.value)} aria-label="Filter by device type">
            <option value="">All device types</option>
            {TYPES.map((t) => <option key={t} value={t}>{cap(t)}</option>)}
          </select>
        </div>
      </div>

      <ErrorBox error={err} />
      {!rows ? (err ? null : <Spinner />) : rows.length === 0 ? (
        <Empty title="No assets discovered yet" body="Devices and services discovered by Network Infrastructure scans appear here automatically." />
      ) : (
        <div className="table-wrap">
          <table className="t">
            <thead>
              <tr>
                <th>Device</th>
                <th>IP address</th>
                <th>Hostname</th>
                <th>Vendor / OS</th>
                <th>Open ports</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((a) => (
                <tr key={a.id}>
                  <td>
                    <span className="row" style={{ gap: 8 }}>
                      <Icon name={a.device_type} size={18} style={{ color: "var(--accent2)" }} />
                      <b>{cap(a.device_type)}</b>
                      <span className="pill" style={{ fontSize: 10 }}>inferred</span>
                    </span>
                  </td>
                  <td className="mono"><b>{a.ip}</b></td>
                  <td>{a.hostname || <span className="faint">-</span>}</td>
                  <td>{a.vendor || a.os ? [a.vendor, a.os].filter(Boolean).join(" / ") : <span className="faint">-</span>}</td>
                  <td>
                    {a.open_ports?.length ? (
                      <div className="row" style={{ gap: 4, flexWrap: "wrap" }}>
                        {a.open_ports.slice(0, 5).map((p) => (
                          <span key={p.port} className="pill mono" style={{ fontSize: 11 }}>{p.port}</span>
                        ))}
                        {a.open_ports.length > 5 && <span className="faint mono">+{a.open_ports.length - 5}</span>}
                      </div>
                    ) : (
                      <span className="faint">-</span>
                    )}
                  </td>
                  <td className="muted tabular">{ago(a.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function AddTarget({ onClose, onDone }) {
  const [f, setF] = useState({ kind: "network", value: "", name: "", include_subdomains: false, note: "" });
  const [ok, setOk] = useState(false); const [err, setErr] = useState(""); const [busy, setBusy] = useState(false); const [res, setRes] = useState(null);
  async function submit(e) {
    e.preventDefault(); setErr(""); setBusy(true);
    try { setRes(await api.post("/targets", { ...f, i_am_authorized: ok })); onDone(); } catch (e2) { setErr(errMsg(e2)); } finally { setBusy(false); }
  }
  if (res) {
    return (
      <Floating title="Target registered" size="narrow" onClose={onClose}>
        <div className="ok-box">{res.status === "approved" ? `${res.value} is authorized and can be scanned.` : `${res.value} is waiting for an Admin to approve it.`}</div>
        <button className="btn" onClick={onClose}>Close</button>
      </Floating>
    );
  }
  return (
    <Floating title="Add an authorized target" size="narrow" onClose={onClose}>
      <form onSubmit={submit}>
        <ErrorBox error={err} />
        <Field label="Type">
          <select className="input" value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value, include_subdomains: false })}>
            <option value="network">Network (IP or CIDR)</option>
            <option value="web">Web (URL or host name)</option>
          </select>
        </Field>
        <Field label={f.kind === "network" ? "IP address or CIDR" : "URL or host name"} hint={f.kind === "network" ? "Up to a /16 for internal networks, /24 for public ranges." : "Only the host name is kept."}>
          <input className="input" value={f.value} onChange={(e) => setF({ ...f, value: e.target.value })} placeholder={f.kind === "network" ? "192.168.1.0/24" : "app.example.com"} required autoFocus />
        </Field>
        <Field label="Label (optional)"><input className="input" value={f.name} maxLength={80} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
        {f.kind === "web" && <label className="check" style={{ marginBottom: 14 }}><input type="checkbox" checked={f.include_subdomains} onChange={(e) => setF({ ...f, include_subdomains: e.target.checked })} /> Include subdomains</label>}
        <Field label="How are you authorized?" hint="Required for public targets (15+ characters): contract, ticket or owner. Public targets also need an Admin's approval.">
          <textarea className="input" rows={3} value={f.note} onChange={(e) => setF({ ...f, note: e.target.value })} />
        </Field>
        <label className="check" style={{ marginBottom: 14 }}><input type="checkbox" checked={ok} onChange={(e) => setOk(e.target.checked)} /> {STATEMENT}</label>
        <button type="submit" className="btn primary block" disabled={busy || !ok}>{busy && <Spinner inline />}{busy ? "Saving..." : "Register target"}</button>
      </form>
    </Floating>
  );
}

function TargetAction({ target, action, onClose, onDone }) {
  const [reason, setReason] = useState(""); const [days, setDays] = useState(180); const [note, setNote] = useState(""); const [ok, setOk] = useState(false);
  const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const titles = { approve: "Approve target", reject: "Reject target", revoke: "Revoke authorization", reauthorize: "Re-authorize target" };
  async function submit(e) {
    e.preventDefault(); setErr(""); setBusy(true);
    try {
      const body = action === "approve" ? { valid_days: Number(days) } : action === "reauthorize" ? { i_am_authorized: ok, note } : { reason };
      await api.post(`/targets/${target.id}/${action}`, body); onDone(); onClose();
    } catch (e2) { setErr(errMsg(e2)); } finally { setBusy(false); }
  }
  return (
    <Floating title={titles[action]} size="narrow" onClose={onClose}>
      <p className="muted" style={{ marginTop: 0 }}><b className="mono">{target.value}</b> ({target.scope_class})</p>
      <form onSubmit={submit}>
        <ErrorBox error={err} />
        {target.attestation_note && action === "approve" && <div className="note"><b>Requested by {target.attested_by_name}:</b> {target.attestation_note}</div>}
        {action === "approve" && <Field label="Authorization valid for"><select className="input" value={days} onChange={(e) => setDays(e.target.value)}>{[30, 90, 180, 365].map((d) => <option key={d} value={d}>{d} days</option>)}</select></Field>}
        {(action === "reject" || action === "revoke") && <Field label="Reason"><input className="input" value={reason} onChange={(e) => setReason(e.target.value)} minLength={3} required autoFocus /></Field>}
        {action === "reauthorize" && (
          <>
            <label className="check" style={{ marginBottom: 12 }}><input type="checkbox" checked={ok} onChange={(e) => setOk(e.target.checked)} /> {STATEMENT}</label>
            <Field label="Note"><textarea className="input" rows={2} value={note} onChange={(e) => setNote(e.target.value)} /></Field>
          </>
        )}
        <button className={"btn " + (action === "approve" || action === "reauthorize" ? "primary" : "danger")} disabled={busy || (action === "reauthorize" && !ok)}>{busy ? "Saving..." : titles[action]}</button>
      </form>
    </Floating>
  );
}

function TargetsTab({ targets, err, onReload }) {
  const { can, refresh } = useApp();
  const [add, setAdd] = useState(false);
  const [act, setAct] = useState(null);
  const [statusFilter, setStatusFilter] = useState("all");

  const admin = can("targets:approve");
  const manage = can("targets:manage");

  const actions = (t) => {
    const a = [];
    if (admin && t.status === "pending") a.push(["approve", "Approve"], ["reject", "Reject"]);
    if (admin && t.status === "approved") a.push(["revoke", "Revoke"]);
    if (manage && (t.status === "expired" || (admin && ["revoked", "rejected"].includes(t.status)))) a.push(["reauthorize", "Re-authorize"]);
    return a;
  };

  const filtered = useMemo(() => {
    if (!targets) return [];
    if (statusFilter === "all") return targets;
    return targets.filter((t) => t.status === statusFilter);
  }, [targets, statusFilter]);

  return (
    <div>
      <div className="spread" style={{ marginBottom: 14, flexWrap: "wrap", gap: 10 }}>
        <div className="chips" style={{ margin: 0 }}>
          {[
            ["all", "All Targets"],
            ["approved", "Approved"],
            ["pending", "Pending Review"],
            ["revoked", "Revoked / Rejected"],
          ].map(([id, label]) => (
            <button key={id} type="button" className={"chip" + (statusFilter === id ? " active" : "")} onClick={() => setStatusFilter(id)}>
              {label}
            </button>
          ))}
        </div>
        {manage && <button type="button" className="btn primary small" onClick={() => setAdd(true)}><Icon name="plus" size={15} /> Add target</button>}
      </div>

      <ErrorBox error={err} />
      {!targets ? (err ? null : <Spinner />) : filtered.length === 0 ? (
        <Empty title="No matching targets" body="Register the domains, apps, and internal CIDRs your organization is authorized to test." />
      ) : (
        <div className="table-wrap">
          <table className="t">
            <thead><tr><th>Authorized Scope</th><th>Class</th><th>Status</th><th>Attested / Approved by</th><th>Valid until</th><th style={{ textAlign: "right" }}>Governance</th></tr></thead>
            <tbody>
              {filtered.map((t) => (
                <tr key={t.id}>
                  <td>
                    <b className="mono">{t.value}</b>
                    {t.include_subdomains && <span className="pill info" style={{ marginLeft: 6, fontSize: 10 }}>+ subdomains</span>}
                    <div className="faint" style={{ fontSize: 12 }}>{cap(t.kind)}{t.name ? ` · ${t.name}` : ""}</div>
                  </td>
                  <td>
                    <span className={"pill " + (t.scope_class === "public" ? "warn" : "info")}>
                      {t.scope_class === "public" ? "Public Surface" : "Internal LAN"}
                    </span>
                  </td>
                  <td>
                    <StatusPill status={t.status} />
                    {t.ended_reason && <div className="faint" style={{ fontSize: 11, marginTop: 3 }}>{t.ended_reason}</div>}
                  </td>
                  <td>
                    <span>{t.attested_by_name || "-"}</span>
                    {t.approval_basis && (
                      <div className="faint" style={{ fontSize: 11 }}>
                        {t.approval_basis === "admin" ? "Approved by Admin" : "Internal auto-scope"}
                      </div>
                    )}
                  </td>
                  <td className="muted tabular">{t.expires_at ? fmtDate(t.expires_at) : "-"}</td>
                  <td>
                    <div className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
                      {actions(t).map(([id, label]) => (
                        <button
                          type="button"
                          key={id}
                          className={"btn small" + (id === "approve" ? " primary" : id === "revoke" || id === "reject" ? " danger" : "")}
                          onClick={() => setAct({ target: t, action: id })}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {add && <AddTarget onClose={() => setAdd(false)} onDone={() => { onReload(); refresh(); }} />}
      {act && <TargetAction target={act.target} action={act.action} onClose={() => setAct(null)} onDone={() => { onReload(); refresh(); }} />}
    </div>
  );
}

export default function Assets() {
  const { tick } = useApp();
  const [tab, setTab] = useState("assets");
  const [assets, setAssets] = useState(null);
  const [assetsErr, setAssetsErr] = useState("");
  const [q, setQ] = useState("");
  const [type, setType] = useState("");
  const [targets, setTargets] = useState(null);
  const [targetsErr, setTargetsErr] = useState("");

  useEffect(() => {
    const p = new URLSearchParams();
    if (q.trim()) p.set("q", q.trim());
    if (type) p.set("device_type", type);
    const t = setTimeout(() => api.get("/assets?" + p.toString()).then(setAssets).catch((e) => setAssetsErr(errMsg(e))), 180);
    return () => clearTimeout(t);
  }, [q, type, tick]);

  const loadTargets = useCallback(() => {
    api.get("/targets").then(setTargets).catch((e) => setTargetsErr(errMsg(e)));
  }, []);
  useEffect(() => { loadTargets(); }, [loadTargets, tick]);

  const kpis = useMemo(() => {
    const aList = Array.isArray(assets) ? assets : [];
    const tList = Array.isArray(targets) ? targets : [];
    const totalPorts = aList.reduce((acc, a) => acc + (a.open_ports?.length || 0), 0);
    const approvedCount = tList.filter((t) => t.status === "approved").length;
    const pendingCount = tList.filter((t) => t.status === "pending").length;
    return { hosts: aList.length, totalPorts, approvedCount, pendingCount };
  }, [assets, targets]);

  return (
    <>
      <PageHeader
        title="Assets & Scope Governance"
        sub="Separate your live Attack Surface Inventory (discovered devices) from your Legal Scope Allowlist (approved scan targets)"
      >
        <span className="pill ok">Scope Guardrail Active</span>
      </PageHeader>

      <div className="grid-4" style={{ marginBottom: 16 }}>
        <div className="stat static">
          <div className="label"><span>Discovered Hosts</span><Icon name="server" size={16} /></div>
          <div className="value">{kpis.hosts}</div>
          <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>Cataloged across scans</div>
        </div>
        <div className="stat static">
          <div className="label"><span>Exposed TCP Services</span><Icon name="network" size={16} /></div>
          <div className="value" style={{ color: "var(--accent2)" }}>{kpis.totalPorts}</div>
          <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>Total open ports detected</div>
        </div>
        <div className="stat static">
          <div className="label"><span>Authorized Scopes</span><Icon name="shield" size={16} /></div>
          <div className="value" style={{ color: "var(--ok)" }}>{kpis.approvedCount}</div>
          <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>Permitted domains &amp; CIDRs</div>
        </div>
        <div className="stat static">
          <div className="label"><span>Pending Scope Review</span><Icon name="clock" size={16} /></div>
          <div className="value" style={{ color: kpis.pendingCount > 0 ? "var(--medium)" : "var(--text)" }}>{kpis.pendingCount}</div>
          <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>Awaiting admin approval</div>
        </div>
      </div>

      <div className="panel subtle spread" style={{ marginBottom: 16, gap: 12, flexWrap: "wrap" }}>
        <div className="row" style={{ gap: 10 }}>
          <Icon name="shield" size={18} style={{ color: "var(--accent2)" }} />
          <div style={{ fontSize: 13 }}>
            <b>How this page works:</b> Orion refuses any scan unless its domain or IP range is approved under <b>Authorized targets</b>. Every host and open port found during those scans is automatically tracked under <b>Discovered assets</b>.
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="tabs" role="tablist">
          <button type="button" role="tab" aria-selected={tab === "assets"} className={tab === "assets" ? "active" : ""} onClick={() => setTab("assets")}>
            <Icon name="server" size={15} /> Discovered assets ({kpis.hosts})
          </button>
          <button type="button" role="tab" aria-selected={tab === "targets"} className={tab === "targets" ? "active" : ""} onClick={() => setTab("targets")}>
            <Icon name="target" size={15} /> Authorized targets ({targets?.length || 0})
          </button>
        </div>
        {tab === "assets" ? (
          <AssetsTable rows={assets} err={assetsErr} q={q} setQ={setQ} type={type} setType={setType} />
        ) : (
          <TargetsTab targets={targets} err={targetsErr} onReload={loadTargets} />
        )}
      </div>
    </>
  );
}
