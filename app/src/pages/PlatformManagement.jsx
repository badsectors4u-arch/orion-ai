import { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "../api.js";
import { Icon } from "../icons.jsx";
import { ConfirmDialog, Empty, ErrorBox, Field, Floating, PageHeader, Panel, Progress, Spinner, SuccessBox } from "../ui.jsx";
import { errMsg, fmtDate } from "../util.js";

const PLAN_BADGE = {
  free: "pill",
  starter: "pill info",
  pro: "pill purple",
  enterprise: "pill warn",
};

const DEFAULT_SETTINGS = {
  network_scan_credits: 5,
  standard_scan_credits: 10,
  advanced_base_credits: 4,
  advanced_credits_per_min: 3,
  min_advanced_minutes: 7,
  max_advanced_minutes: 30,
  allow_public_registration: true,
  require_target_approval_public: true,
  session_timeout_minutes: 10080,
  max_failed_logins: 5,
  global_rate_limit_rps: 25,
  max_concurrent_scans: 4,
  enable_playwright_dom_xss: true,
  enable_ai_deep_hunter: true,
  maintenance_mode: false,
  email_notifications_enabled: true,
  smtp_sender_name: "Orion Security",
  webhook_url: "",
};

function ToggleRow({ label, hint, checked, onChange, tone = "default" }) {
  return (
    <label className="setting-toggle-row">
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ fontWeight: 600, fontSize: 13.5, color: tone === "danger" && checked ? "var(--critical)" : "var(--text)" }}>
          {label}
        </div>
        {hint && <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>{hint}</div>}
      </div>
      <input
        type="checkbox"
        className="toggle-switch"
        checked={!!checked}
        onChange={(e) => onChange(e.target.checked)}
        aria-label={label}
      />
    </label>
  );
}

export default function PlatformManagement() {
  const [tab, setTab] = useState("members");
  const [stats, setStats] = useState(null);
  const [members, setMembers] = useState([]);
  const [plans, setPlans] = useState([]);
  const [settings, setSettings] = useState(DEFAULT_SETTINGS);
  const [auditLogs, setAuditLogs] = useState([]);
  const [auditQuery, setAuditQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState("");
  const [actionMsg, setActionMsg] = useState("");

  const [search, setSearch] = useState("");
  const [planFilter, setPlanFilter] = useState("all");

  // Modals & action states
  const [bonusModalUser, setBonusModalUser] = useState(null);
  const [bonusAmount, setBonusAmount] = useState(100);
  const [bonusBusy, setBonusBusy] = useState(false);

  const [planModalUser, setPlanModalUser] = useState(null);
  const [selectedPlanId, setSelectedPlanId] = useState("");
  const [planBusy, setPlanBusy] = useState(false);

  const [scansModalUser, setScansModalUser] = useState(null);
  const [userScans, setUserScans] = useState([]);
  const [scansLoading, setScansLoading] = useState(false);

  const [editingPlan, setEditingPlan] = useState(null);
  const [savePlanBusy, setSavePlanBusy] = useState(false);

  const [settingsBusy, setSettingsBusy] = useState(false);
  const [diagBusy, setDiagBusy] = useState("");
  const [testEmailAddr, setTestEmailAddr] = useState("");

  const [confirmAction, setConfirmAction] = useState(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    setErr("");
    try {
      const [sData, mData, pData, stData, lData] = await Promise.all([
        api.get("/platform/stats"),
        api.get("/platform/members"),
        api.get("/platform/plans"),
        api.get("/platform/settings").catch(() => DEFAULT_SETTINGS),
        api.get("/platform/audit-logs").catch(() => []),
      ]);
      setStats(sData);
      setMembers(Array.isArray(mData) ? mData : []);
      setPlans(Array.isArray(pData) ? pData : []);
      if (stData && typeof stData === "object") setSettings({ ...DEFAULT_SETTINGS, ...stData });
      setAuditLogs(Array.isArray(lData) ? lData : []);
    } catch (e) {
      setErr("Failed to load platform administration data: " + errMsg(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { loadData(); }, [loadData]);

  const showMsg = (msg) => {
    setActionMsg(msg);
    setTimeout(() => setActionMsg(""), 4500);
  };

  const handleGrantBonus = async (e) => {
    e && e.preventDefault();
    if (!bonusModalUser || Number(bonusAmount) <= 0) return;
    setBonusBusy(true);
    setErr("");
    try {
      const res = await api.post(`/platform/members/${bonusModalUser.id}/bonus-credits`, { amount: Number(bonusAmount) });
      showMsg(res.message || `Granted +${bonusAmount} bonus credits to ${bonusModalUser.username}.`);
      setBonusModalUser(null);
      loadData();
    } catch (exc) {
      setErr(errMsg(exc));
    } finally {
      setBonusBusy(false);
    }
  };

  const handleChangePlan = async () => {
    if (!planModalUser || !selectedPlanId) return;
    setPlanBusy(true);
    setErr("");
    try {
      const res = await api.post(`/platform/members/${planModalUser.id}/plan`, { plan_id: selectedPlanId });
      showMsg(res.message || `Updated plan for ${planModalUser.username}.`);
      setPlanModalUser(null);
      loadData();
    } catch (exc) {
      setErr(errMsg(exc));
    } finally {
      setPlanBusy(false);
    }
  };

  const executeConfirmAction = async () => {
    if (!confirmAction) return;
    setConfirmBusy(true);
    setErr("");
    const u = confirmAction.user;
    try {
      if (confirmAction.type === "status") {
        const nextStatus = !u.is_active;
        await api.post(`/platform/members/${u.id}/status`, { is_active: nextStatus });
        showMsg(`Member ${u.username} is now ${nextStatus ? "Active" : "Suspended"}.`);
      } else if (confirmAction.type === "delete") {
        const res = await api.del(`/platform/members/${u.id}`);
        showMsg(res.message || `Member ${u.username} removed permanently.`);
      }
      setConfirmAction(null);
      loadData();
    } catch (exc) {
      setErr(errMsg(exc));
    } finally {
      setConfirmBusy(false);
    }
  };

  const handleOpenScans = async (user) => {
    setScansModalUser(user);
    setScansLoading(true);
    setErr("");
    try {
      const s = await api.get(`/platform/members/${user.id}/scans`);
      setUserScans(Array.isArray(s) ? s : []);
    } catch (exc) {
      setErr(errMsg(exc));
      setUserScans([]);
    } finally {
      setScansLoading(false);
    }
  };

  const handleSavePlan = async (p) => {
    setSavePlanBusy(true);
    setErr("");
    try {
      const cLimit = Number(p.credits_limit ?? p.scan_limit ?? 100);
      await api.put(`/platform/plans/${p.id}`, {
        name: p.name,
        price_monthly: Number(p.price_monthly),
        price_yearly: Number(p.price_yearly),
        credits_limit: cLimit,
        scan_limit: cLimit,
        description: p.description,
        features: p.features || {},
        is_active: p.is_active !== false,
      });
      showMsg(`Plan ${p.name} updated.`);
      setEditingPlan(null);
      loadData();
    } catch (exc) {
      setErr(errMsg(exc));
    } finally {
      setSavePlanBusy(false);
    }
  };

  const handleSaveSettings = async (e) => {
    e && e.preventDefault();
    setSettingsBusy(true);
    setErr("");
    try {
      const payload = {
        network_scan_credits: Number(settings.network_scan_credits),
        standard_scan_credits: Number(settings.standard_scan_credits),
        advanced_base_credits: Number(settings.advanced_base_credits),
        advanced_credits_per_min: Number(settings.advanced_credits_per_min),
        min_advanced_minutes: Number(settings.min_advanced_minutes),
        max_advanced_minutes: Number(settings.max_advanced_minutes),
        allow_public_registration: !!settings.allow_public_registration,
        require_target_approval_public: !!settings.require_target_approval_public,
        session_timeout_minutes: Number(settings.session_timeout_minutes),
        max_failed_logins: Number(settings.max_failed_logins),
        global_rate_limit_rps: Number(settings.global_rate_limit_rps),
        max_concurrent_scans: Number(settings.max_concurrent_scans),
        enable_playwright_dom_xss: !!settings.enable_playwright_dom_xss,
        enable_ai_deep_hunter: !!settings.enable_ai_deep_hunter,
        maintenance_mode: !!settings.maintenance_mode,
        email_notifications_enabled: !!settings.email_notifications_enabled,
        smtp_sender_name: String(settings.smtp_sender_name || "Orion Security"),
        webhook_url: String(settings.webhook_url || "").trim(),
      };
      const res = await api.put("/platform/settings", payload);
      if (res?.settings) setSettings({ ...DEFAULT_SETTINGS, ...res.settings });
      showMsg("Platform configuration saved and active immediately.");
      loadData();
    } catch (exc) {
      setErr(errMsg(exc));
    } finally {
      setSettingsBusy(false);
    }
  };

  const runDiagnostic = async (kind) => {
    setDiagBusy(kind);
    setErr("");
    try {
      if (kind === "email") {
        const res = await api.post("/platform/settings/test-email", { to_email: testEmailAddr.trim() || undefined });
        showMsg(res.message || "SMTP diagnostic completed.");
      } else {
        const res = await api.post("/platform/settings/test-webhook", { webhook_url: settings.webhook_url || "" });
        showMsg(res.message || "Webhook test completed.");
      }
    } catch (exc) {
      setErr(errMsg(exc));
    } finally {
      setDiagBusy("");
    }
  };

  const filteredMembers = useMemo(() => {
    return members.filter((m) => {
      const q = search.toLowerCase();
      const matchSearch =
        (m.username || "").toLowerCase().includes(q) ||
        (m.email || "").toLowerCase().includes(q) ||
        (m.organization || "").toLowerCase().includes(q);
      const matchPlan = planFilter === "all" || m.plan_id === planFilter;
      return matchSearch && matchPlan;
    });
  }, [members, search, planFilter]);

  const filteredLogs = useMemo(() => {
    const q = auditQuery.trim().toLowerCase();
    if (!q) return auditLogs;
    return auditLogs.filter((l) =>
      [l.action, l.username, l.organization, l.detail, l.ip].some((v) => String(v || "").toLowerCase().includes(q))
    );
  }, [auditLogs, auditQuery]);

  if (loading && !stats) return <Spinner />;

  const minCost = Number(settings.advanced_base_credits) + Number(settings.min_advanced_minutes) * Number(settings.advanced_credits_per_min);
  const maxCost = Number(settings.advanced_base_credits) + Number(settings.max_advanced_minutes) * Number(settings.advanced_credits_per_min);

  return (
    <>
      <PageHeader title="Platform Administration" sub="Control credit pricing, member subscriptions, engine guardrails, authentication policy, and system telemetry">
        {settings.maintenance_mode && <span className="pill critical">Maintenance Mode</span>}
        <span className="pill warn">Platform Owner</span>
        <button type="button" className="btn small" onClick={loadData} disabled={loading}>
          {loading ? <Spinner inline /> : <Icon name="refresh" size={14} />} Refresh
        </button>
      </PageHeader>

      <ErrorBox error={err} />
      <SuccessBox message={actionMsg} />

      {stats && (
        <div className="grid-4" style={{ marginBottom: 20 }}>
          <div className="stat static">
            <div className="label"><span>Total Members</span><Icon name="users" size={16} /></div>
            <div className="value">{stats.total_members}</div>
            <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>{stats.active_members} active accounts</div>
          </div>

          <div className="stat static">
            <div className="label"><span>Credits Used (Month)</span><Icon name="zap" size={16} /></div>
            <div className="value" style={{ color: "var(--accent2)" }}>{(stats.credits_consumed_month ?? 0).toLocaleString()}</div>
            <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>Across {stats.total_scans} total scans</div>
          </div>

          <div className="stat static">
            <div className="label"><span>Engine Guardrails</span><Icon name="shield" size={16} /></div>
            <div className="value" style={{ fontSize: 22, color: settings.maintenance_mode ? "var(--critical)" : "var(--ok)" }}>
              {settings.maintenance_mode ? "Paused" : `${settings.global_rate_limit_rps} RPS`}
            </div>
            <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>
              Playwright: {settings.enable_playwright_dom_xss ? "ON" : "OFF"} · AI Hunter: {settings.enable_ai_deep_hunter ? "ON" : "OFF"}
            </div>
          </div>

          <div className="stat static">
            <div className="label"><span>Estimated MRR</span><Icon name="pricing" size={16} /></div>
            <div className="value" style={{ color: "var(--medium)" }}>${(stats.estimated_mrr || 0).toLocaleString()}</div>
            <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>Active tier subscription revenue</div>
          </div>
        </div>
      )}

      <div className="tabs" role="tablist">
        <button type="button" role="tab" aria-selected={tab === "overview"} className={tab === "overview" ? "active" : ""} onClick={() => setTab("overview")}>
          <Icon name="dashboard" size={15} /> Overview
        </button>
        <button type="button" role="tab" aria-selected={tab === "members"} className={tab === "members" ? "active" : ""} onClick={() => setTab("members")}>
          <Icon name="users" size={15} /> Members ({members.length})
        </button>
        <button type="button" role="tab" aria-selected={tab === "plans"} className={tab === "plans" ? "active" : ""} onClick={() => setTab("plans")}>
          <Icon name="pricing" size={15} /> Credit Plans ({plans.length})
        </button>
        <button type="button" role="tab" aria-selected={tab === "settings"} className={tab === "settings" ? "active" : ""} onClick={() => setTab("settings")}>
          <Icon name="settings" size={15} /> Platform Settings
        </button>
        <button type="button" role="tab" aria-selected={tab === "audit"} className={tab === "audit" ? "active" : ""} onClick={() => setTab("audit")}>
          <Icon name="terminal" size={15} /> Audit Log ({auditLogs.length})
        </button>
      </div>

      {tab === "overview" && stats && (
        <div className="grid-2">
          <Panel title="Subscription Tier Distribution" sub="Subscribers and monthly credit caps across all tiers">
            <div className="stack-sm">
              {Object.entries(stats.plans_breakdown || {}).map(([pid, info]) => {
                const share = stats.total_members > 0 ? Math.round((info.count / stats.total_members) * 100) : 0;
                return (
                  <div key={pid} className="panel subtle" style={{ padding: 12 }}>
                    <div className="spread" style={{ marginBottom: 6 }}>
                      <div className="row" style={{ gap: 8 }}>
                        <span className={PLAN_BADGE[pid] || "pill info"}>{info.name}</span>
                        <span className="muted mono" style={{ fontSize: 12 }}>
                          {info.credits_limit >= 999999 ? "Unlimited credits" : `${info.credits_limit?.toLocaleString?.() || info.credits_limit} cr/mo`}
                        </span>
                      </div>
                      <b className="tabular">{info.count} users (${info.price}/mo)</b>
                    </div>
                    <Progress value={share} status={info.count > 0 ? "success" : ""} />
                  </div>
                );
              })}
            </div>
          </Panel>

          <Panel title="Active Control Plane Posture" sub="Live security and billing policy switches applied platform-wide">
            <div className="stack-sm">
              <div className="panel subtle spread">
                <span>Public Self-Registration</span>
                <span className={"pill " + (settings.allow_public_registration ? "ok" : "warn")}>
                  {settings.allow_public_registration ? "Open" : "Restricted"}
                </span>
              </div>
              <div className="panel subtle spread">
                <span>Advanced Audit Rate Model</span>
                <span className="mono pill info">{settings.advanced_base_credits} base + {settings.advanced_credits_per_min}/min ({settings.min_advanced_minutes}–{settings.max_advanced_minutes}m)</span>
              </div>
              <div className="panel subtle spread">
                <span>Headless Chromium DOM XSS</span>
                <span className={"pill " + (settings.enable_playwright_dom_xss ? "ok" : "revoked")}>
                  {settings.enable_playwright_dom_xss ? "Enabled" : "Disabled"}
                </span>
              </div>
              <div className="panel subtle spread">
                <span>AI Deep Hunter Autonomous Engine</span>
                <span className={"pill " + (settings.enable_ai_deep_hunter ? "ok" : "revoked")}>
                  {settings.enable_ai_deep_hunter ? "Enabled" : "Disabled"}
                </span>
              </div>
              <div className="panel subtle spread">
                <span>Session TTL / Max Login Failures</span>
                <span className="mono pill">{settings.session_timeout_minutes}m · {settings.max_failed_logins} attempts</span>
              </div>
            </div>
          </Panel>
        </div>
      )}

      {tab === "members" && (
        <div className="panel">
          <div className="row" style={{ marginBottom: 16 }}>
            <div className="search-wrap">
              <span className="search-icon"><Icon name="search" size={16} /></span>
              <input
                type="text"
                className="input"
                placeholder="Search members by username, email, or organization"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                aria-label="Search members"
              />
            </div>

            <select className="input" style={{ width: 180 }} value={planFilter} onChange={(e) => setPlanFilter(e.target.value)} aria-label="Filter by plan">
              <option value="all">All Plans</option>
              <option value="free">Free Starter</option>
              <option value="starter">Pro Pentester</option>
              <option value="pro">Security Team</option>
              <option value="enterprise">Enterprise</option>
            </select>
          </div>

          {filteredMembers.length === 0 ? (
            <Empty title="No matching members">Adjust your search or plan filter.</Empty>
          ) : (
            <div className="table-wrap">
              <table className="t">
                <thead>
                  <tr>
                    <th>Member</th>
                    <th>Organization</th>
                    <th>Plan</th>
                    <th>Credits Usage</th>
                    <th>Bonus Credits</th>
                    <th>Status</th>
                    <th style={{ textAlign: "right" }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredMembers.map((m) => {
                    const isOwner = m.is_super_admin;
                    const cUsed = m.credits_used ?? m.scans_count ?? 0;
                    const cLimit = m.credits_limit ?? m.scan_limit ?? 100;
                    const cRemain = m.credits_remaining ?? m.scans_remaining ?? 0;
                    const cBonus = m.bonus_credits ?? m.bonus_scans ?? 0;
                    const pct = Math.min(100, Math.round((cUsed / (cLimit || 1)) * 100));

                    return (
                      <tr key={m.id}>
                        <td>
                          <div className="row" style={{ gap: 6 }}>
                            <b>{m.username}</b>
                            {isOwner && <span className="pill warn">Owner</span>}
                          </div>
                          <div className="faint" style={{ fontSize: 12 }}>{m.email}</div>
                        </td>
                        <td className="muted">{m.organization || "-"}</td>
                        <td><span className={PLAN_BADGE[m.plan_id] || "pill info"}>{m.plan_name}</span></td>
                        <td style={{ minWidth: 175 }}>
                          {isOwner || cLimit >= 999999 ? (
                            <span className="pill warn">Unlimited Credits</span>
                          ) : (
                            <div className="stack-sm" style={{ gap: 4 }}>
                              <div className="spread tabular" style={{ fontSize: 12 }}>
                                <span>{cUsed.toLocaleString()} / {cLimit.toLocaleString()} cr</span>
                                <span style={{ color: cRemain > 0 ? "var(--ok)" : "var(--critical)" }}>{cRemain.toLocaleString()} left</span>
                              </div>
                              <Progress value={pct} status={pct > 85 ? "failed" : ""} />
                            </div>
                          )}
                        </td>
                        <td>
                          {cBonus > 0 ? (
                            <span className="pill ok">+{cBonus.toLocaleString()} cr</span>
                          ) : (
                            <span className="muted tabular">0</span>
                          )}
                        </td>
                        <td>
                          <span className={"pill " + (m.is_active ? "ok" : "bad")}>
                            {m.is_active ? "Active" : "Suspended"}
                          </span>
                        </td>
                        <td>
                          <div className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
                            <button type="button" className="btn small ghost" onClick={() => { setBonusModalUser(m); setBonusAmount(100); }}>
                              <Icon name="zap" size={13} /> Bonus
                            </button>
                            <button type="button" className="btn small ghost" onClick={() => { setPlanModalUser(m); setSelectedPlanId(m.plan_id); }}>
                              Plan
                            </button>
                            <button type="button" className="btn small ghost" onClick={() => handleOpenScans(m)} aria-label={`View scans for ${m.username}`}>
                              <Icon name="scans" size={14} />
                            </button>
                            {!isOwner && (
                              <>
                                <button
                                  type="button"
                                  className="btn small ghost"
                                  style={{ color: m.is_active ? "var(--critical)" : "var(--ok)" }}
                                  onClick={() => setConfirmAction({ type: "status", user: m })}
                                >
                                  {m.is_active ? "Suspend" : "Activate"}
                                </button>
                                <button
                                  type="button"
                                  className="btn small ghost"
                                  style={{ color: "var(--critical)" }}
                                  onClick={() => setConfirmAction({ type: "delete", user: m })}
                                  aria-label={`Delete ${m.username}`}
                                >
                                  <Icon name="trash" size={14} />
                                </button>
                              </>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === "plans" && (
        <div className="grid-4" style={{ alignItems: "stretch" }}>
          {plans.map((p) => {
            const isEditing = editingPlan && editingPlan.id === p.id;
            const current = isEditing ? editingPlan : p;
            const cLimit = Number(current.credits_limit ?? current.scan_limit ?? 100);

            return (
              <div key={p.id} className="panel" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between" }}>
                <div>
                  <div className="spread" style={{ marginBottom: 10 }}>
                    <span className={PLAN_BADGE[p.id] || "pill info"} style={{ textTransform: "uppercase" }}>{p.id}</span>
                    {cLimit >= 999999 && <span className="pill warn">Unlimited</span>}
                  </div>

                  {isEditing ? (
                    <div className="stack-sm">
                      <Field label="Plan Name">
                        <input className="input" value={current.name} onChange={(e) => setEditingPlan({ ...current, name: e.target.value })} />
                      </Field>
                      <div className="grid-2" style={{ gap: 8 }}>
                        <Field label="Price/mo ($)">
                          <input className="input" type="number" value={current.price_monthly} onChange={(e) => setEditingPlan({ ...current, price_monthly: e.target.value })} />
                        </Field>
                        <Field label="Credits/mo">
                          <input
                            className="input"
                            type="number"
                            value={cLimit}
                            onChange={(e) => setEditingPlan({ ...current, credits_limit: e.target.value, scan_limit: e.target.value })}
                          />
                        </Field>
                      </div>
                      <Field label="Description">
                        <textarea className="input" rows={2} value={current.description} onChange={(e) => setEditingPlan({ ...current, description: e.target.value })} />
                      </Field>
                      <div className="panel subtle stack-sm" style={{ padding: 12 }}>
                        <label className="check">
                          <input type="checkbox" checked={!!current.features?.deep_hunter} onChange={(e) => setEditingPlan({ ...current, features: { ...current.features, deep_hunter: e.target.checked } })} />
                          <span>AI Deep Hunter</span>
                        </label>
                        <label className="check">
                          <input type="checkbox" checked={!!current.features?.attack_graph} onChange={(e) => setEditingPlan({ ...current, features: { ...current.features, attack_graph: e.target.checked } })} />
                          <span>Attack Graph &amp; Chains</span>
                        </label>
                        <label className="check">
                          <input type="checkbox" checked={!!current.features?.ai_copilot} onChange={(e) => setEditingPlan({ ...current, features: { ...current.features, ai_copilot: e.target.checked } })} />
                          <span>AI Security Copilot</span>
                        </label>
                        <label className="check">
                          <input type="checkbox" checked={!!current.features?.export_pdf} onChange={(e) => setEditingPlan({ ...current, features: { ...current.features, export_pdf: e.target.checked } })} />
                          <span>Executive PDF Export</span>
                        </label>
                      </div>
                    </div>
                  ) : (
                    <>
                      <h3 style={{ fontSize: 18 }}>{p.name}</h3>
                      <div className="tabular" style={{ fontSize: 26, fontWeight: 600, margin: "10px 0 6px" }}>
                        ${p.price_monthly} <span className="muted" style={{ fontSize: 13, fontWeight: 400 }}>/ month</span>
                      </div>
                      <p className="muted" style={{ fontSize: 12.5, minHeight: 36, margin: "0 0 14px" }}>{p.description}</p>

                      <div style={{ padding: 12, borderRadius: 8, background: "var(--bg)", border: "1px solid var(--border)", marginBottom: 14, fontSize: 12.5 }}>
                        <div className="spread" style={{ marginBottom: 6 }}>
                          <span className="muted">Monthly Credits</span>
                          <b className="tabular">{cLimit >= 999999 ? "Unlimited" : `${cLimit.toLocaleString()} credits`}</b>
                        </div>
                        <div className="spread">
                          <span className="muted">Engines</span>
                          <b>{p.features?.engines?.includes("all") ? "All 19 + Browser" : `${p.features?.engines?.length || 4} Engines`}</b>
                        </div>
                      </div>

                      <ul style={{ listStyle: "none", padding: 0, margin: "0 0 16px", fontSize: 12.5, display: "flex", flexDirection: "column", gap: 6 }}>
                        <li className="row" style={{ color: p.features?.deep_hunter ? "var(--text)" : "var(--faint)" }}>
                          <Icon name="check" size={14} style={{ color: p.features?.deep_hunter ? "var(--ok)" : "var(--faint)" }} />
                          AI Deep Hunter
                        </li>
                        <li className="row" style={{ color: p.features?.attack_graph ? "var(--text)" : "var(--faint)" }}>
                          <Icon name="check" size={14} style={{ color: p.features?.attack_graph ? "var(--ok)" : "var(--faint)" }} />
                          Attack Graph &amp; Chains
                        </li>
                        <li className="row" style={{ color: p.features?.ai_copilot ? "var(--text)" : "var(--faint)" }}>
                          <Icon name="check" size={14} style={{ color: p.features?.ai_copilot ? "var(--ok)" : "var(--faint)" }} />
                          AI Security Copilot
                        </li>
                        <li className="row" style={{ color: p.features?.export_pdf ? "var(--text)" : "var(--faint)" }}>
                          <Icon name="check" size={14} style={{ color: p.features?.export_pdf ? "var(--ok)" : "var(--faint)" }} />
                          Executive PDF Reports
                        </li>
                      </ul>
                    </>
                  )}
                </div>

                <div style={{ paddingTop: 14, borderTop: "1px solid var(--border)" }}>
                  {isEditing ? (
                    <div className="row">
                      <button type="button" className="btn primary small" style={{ flex: 1 }} disabled={savePlanBusy} onClick={() => handleSavePlan(editingPlan)}>
                        {savePlanBusy && <Spinner inline />}Save Plan
                      </button>
                      <button type="button" className="btn ghost small" onClick={() => setEditingPlan(null)} disabled={savePlanBusy}>Cancel</button>
                    </div>
                  ) : (
                    <button type="button" className="btn small block" onClick={() => setEditingPlan({ ...p })}>Edit Pricing &amp; Credits</button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {tab === "settings" && (
        <form onSubmit={handleSaveSettings} className="stack-md">
          <div className="grid-2" style={{ alignItems: "start" }}>
            <Panel title="Credit Pricing & Deep Audit Limits" sub="Configure global credit rates and variable deep audit duration window">
              <div className="grid-2">
                <Field label="Network Scan (Credits)">
                  <input className="input" type="number" min="1" max="500" value={settings.network_scan_credits} onChange={(e) => setSettings({ ...settings, network_scan_credits: e.target.value })} />
                </Field>
                <Field label="Standard Web Scan (Credits)">
                  <input className="input" type="number" min="1" max="500" value={settings.standard_scan_credits} onChange={(e) => setSettings({ ...settings, standard_scan_credits: e.target.value })} />
                </Field>
                <Field label="Advanced Base Cost">
                  <input className="input" type="number" min="0" max="500" value={settings.advanced_base_credits} onChange={(e) => setSettings({ ...settings, advanced_base_credits: e.target.value })} />
                </Field>
                <Field label="Advanced Rate / Minute">
                  <input className="input" type="number" min="1" max="200" value={settings.advanced_credits_per_min} onChange={(e) => setSettings({ ...settings, advanced_credits_per_min: e.target.value })} />
                </Field>
                <Field label="Min Deep Audit (Min)">
                  <input className="input" type="number" min="5" max="30" value={settings.min_advanced_minutes} onChange={(e) => setSettings({ ...settings, min_advanced_minutes: e.target.value })} />
                </Field>
                <Field label="Max Deep Audit (Min)">
                  <input className="input" type="number" min="7" max="60" value={settings.max_advanced_minutes} onChange={(e) => setSettings({ ...settings, max_advanced_minutes: e.target.value })} />
                </Field>
              </div>
              <div className="note" style={{ marginBottom: 0 }}>
                Live range preview: <b className="mono">{settings.min_advanced_minutes}m = {minCost} Credits</b> up to <b className="mono">{settings.max_advanced_minutes}m = {maxCost} Credits</b>.
              </div>
            </Panel>

            <Panel title="Access, Auth & Lockout Policy" sub="Platform-wide authentication lifecycle and self-service registration rules">
              <div className="stack-sm">
                <ToggleRow
                  label="Allow Public Self-Registration"
                  hint="When disabled, sign-up requests return HTTP 403 and only admins can invite members."
                  checked={settings.allow_public_registration}
                  onChange={(v) => setSettings({ ...settings, allow_public_registration: v })}
                />
                <ToggleRow
                  label="Require Admin Target Approval (Public Scope)"
                  hint="Hold newly submitted public web targets until reviewed by an organization admin."
                  checked={settings.require_target_approval_public}
                  onChange={(v) => setSettings({ ...settings, require_target_approval_public: v })}
                />
                <div className="grid-2" style={{ marginTop: 6 }}>
                  <Field label="JWT Session Timeout (Min)">
                    <input className="input" type="number" min="5" max="43200" value={settings.session_timeout_minutes} onChange={(e) => setSettings({ ...settings, session_timeout_minutes: e.target.value })} />
                  </Field>
                  <Field label="Lockout Failed Attempts">
                    <input className="input" type="number" min="3" max="20" value={settings.max_failed_logins} onChange={(e) => setSettings({ ...settings, max_failed_logins: e.target.value })} />
                  </Field>
                </div>
              </div>
            </Panel>
          </div>

          <div className="grid-2" style={{ alignItems: "start" }}>
            <Panel title="Engine Controls & Guardrails" sub="Global throughput ceilings and scanner capability switches">
              <div className="stack-sm">
                <ToggleRow
                  label="Headless Chromium DOM XSS (Playwright)"
                  hint="Executes real browser DOM sinks across Angular/React hash routes and search inputs."
                  checked={settings.enable_playwright_dom_xss}
                  onChange={(v) => setSettings({ ...settings, enable_playwright_dom_xss: v })}
                />
                <ToggleRow
                  label="AI Deep Hunter Engine"
                  hint="Enables prolonged LLM hypothesis generation, GraphQL introspection, and Mass Assignment probes."
                  checked={settings.enable_ai_deep_hunter}
                  onChange={(v) => setSettings({ ...settings, enable_ai_deep_hunter: v })}
                />
                <ToggleRow
                  label="Platform Maintenance Mode"
                  hint="Blocks new scan scheduling cleanly (HTTP 503) for non-SuperAdmin accounts during upgrades."
                  checked={settings.maintenance_mode}
                  onChange={(v) => setSettings({ ...settings, maintenance_mode: v })}
                  tone="danger"
                />
                <div className="grid-2" style={{ marginTop: 6 }}>
                  <Field label="Global Rate Limit (RPS)">
                    <input className="input" type="number" min="1" max="500" value={settings.global_rate_limit_rps} onChange={(e) => setSettings({ ...settings, global_rate_limit_rps: e.target.value })} />
                  </Field>
                  <Field label="Max Concurrent Scans">
                    <input className="input" type="number" min="1" max="50" value={settings.max_concurrent_scans} onChange={(e) => setSettings({ ...settings, max_concurrent_scans: e.target.value })} />
                  </Field>
                </div>
              </div>
            </Panel>

            <Panel title="Notifications & Webhook Integration" sub="SMTP sender identity, outbound event webhook, and live transport diagnostics">
              <div className="stack-sm">
                <ToggleRow
                  label="Completion Email Notifications"
                  hint="Automatically email PDF/report completion summaries upon scan finish."
                  checked={settings.email_notifications_enabled}
                  onChange={(v) => setSettings({ ...settings, email_notifications_enabled: v })}
                />
                <Field label="SMTP Sender Display Name">
                  <input className="input" value={settings.smtp_sender_name} onChange={(e) => setSettings({ ...settings, smtp_sender_name: e.target.value })} maxLength={120} />
                </Field>
                <Field label="SIEM / Slack HTTPS Webhook URL (Optional)" hint="Public https:// endpoint only; loopback and RFC-1918 addresses are blocked.">
                  <div className="row">
                    <input className="input" style={{ flex: 1 }} value={settings.webhook_url || ""} onChange={(e) => setSettings({ ...settings, webhook_url: e.target.value })} placeholder="https://hooks.example.com/services/..." />
                    <button type="button" className="btn small" disabled={diagBusy === "webhook"} onClick={() => runDiagnostic("webhook")}>
                      {diagBusy === "webhook" ? <Spinner inline /> : "Test Webhook"}
                    </button>
                  </div>
                </Field>
                <Field label="SMTP Verification Test Recipient">
                  <div className="row">
                    <input className="input" style={{ flex: 1 }} type="email" value={testEmailAddr} onChange={(e) => setTestEmailAddr(e.target.value)} placeholder="Defaults to SuperAdmin email" />
                    <button type="button" className="btn small" disabled={diagBusy === "email"} onClick={() => runDiagnostic("email")}>
                      {diagBusy === "email" ? <Spinner inline /> : "Send Test Email"}
                    </button>
                  </div>
                </Field>
              </div>
            </Panel>
          </div>

          <div className="row" style={{ justifyContent: "flex-end" }}>
            <button type="submit" className="btn primary" disabled={settingsBusy}>
              {settingsBusy ? <Spinner inline /> : <Icon name="check-circle" size={16} />}
              Save All Platform Settings
            </button>
          </div>
        </form>
      )}

      {tab === "audit" && (
        <Panel title="Global Security & Governance Audit Trail" sub="Immutable record of authentication events, credit grants, plan updates, and control-plane changes">
          <div className="search-wrap" style={{ marginBottom: 14, maxWidth: 420 }}>
            <span className="search-icon"><Icon name="search" size={16} /></span>
            <input
              type="text"
              className="input"
              placeholder="Filter audit events by action, user, org, IP, or detail..."
              value={auditQuery}
              onChange={(e) => setAuditQuery(e.target.value)}
              aria-label="Filter audit events"
            />
          </div>
          {filteredLogs.length === 0 ? (
            <Empty title="No audit events match your filter">Clear the search query or refresh to inspect recent activity.</Empty>
          ) : (
            <div className="table-wrap">
              <table className="t">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Actor</th>
                    <th>Organization</th>
                    <th>Action</th>
                    <th>Detail</th>
                    <th>IP Address</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredLogs.map((l) => (
                    <tr key={l.id}>
                      <td className="muted tabular">{fmtDate(l.created_at)}</td>
                      <td><b>{l.username}</b></td>
                      <td className="muted">{l.organization}</td>
                      <td><span className="pill info mono" style={{ fontSize: 11 }}>{l.action}</span></td>
                      <td className="muted" style={{ maxWidth: 340, wordBreak: "break-word" }}>{l.detail || "-"}</td>
                      <td className="mono faint">{l.ip || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      {bonusModalUser && (
        <Floating title="Grant Bonus Credits" size="narrow" onClose={() => setBonusModalUser(null)}>
          <form onSubmit={handleGrantBonus}>
            <p className="muted" style={{ marginTop: 0 }}>
              Allocate extra monthly scan credits for <b>{bonusModalUser.username}</b> ({bonusModalUser.organization || "Personal"}).
            </p>
            <div className="row" style={{ marginBottom: 14, flexWrap: "wrap" }}>
              {[50, 100, 250, 500, 1000].map((amt) => (
                <button type="button" key={amt} className={`btn small ${Number(bonusAmount) === amt ? "primary" : ""}`} onClick={() => setBonusAmount(amt)}>
                  +{amt}
                </button>
              ))}
            </div>
            <Field label="Custom credit amount">
              <input className="input" type="number" min="1" max="50000" value={bonusAmount} onChange={(e) => setBonusAmount(Number(e.target.value))} required />
            </Field>
            <div className="row" style={{ justifyContent: "flex-end" }}>
              <button type="button" className="btn ghost" onClick={() => setBonusModalUser(null)}>Cancel</button>
              <button type="submit" className="btn primary" disabled={bonusBusy}>{bonusBusy && <Spinner inline />}Grant Credits</button>
            </div>
          </form>
        </Floating>
      )}

      {planModalUser && (
        <Floating title={`Change Plan: ${planModalUser.username}`} size="narrow" onClose={() => setPlanModalUser(null)}>
          <div className="stack-sm" style={{ marginBottom: 20 }}>
            {plans.map((p) => {
              const cLimit = Number(p.credits_limit ?? p.scan_limit ?? 100);
              return (
                <label
                  key={p.id}
                  className="panel subtle spread"
                  style={{ cursor: "pointer", padding: "12px 14px", borderColor: selectedPlanId === p.id ? "var(--border-strong)" : undefined }}
                >
                  <div className="row" style={{ gap: 10 }}>
                    <input type="radio" name="plan_choice" value={p.id} checked={selectedPlanId === p.id} onChange={() => setSelectedPlanId(p.id)} />
                    <div>
                      <div style={{ fontWeight: 600 }}>{p.name}</div>
                      <div className="muted tabular" style={{ fontSize: 12 }}>
                        {cLimit >= 999999 ? "Unlimited credits" : `${cLimit.toLocaleString()} credits/mo`} · ${p.price_monthly}/mo
                      </div>
                    </div>
                  </div>
                  <b className="tabular">${p.price_monthly}</b>
                </label>
              );
            })}
          </div>
          <div className="row" style={{ justifyContent: "flex-end" }}>
            <button type="button" className="btn ghost" onClick={() => setPlanModalUser(null)}>Cancel</button>
            <button type="button" className="btn primary" disabled={planBusy} onClick={handleChangePlan}>
              {planBusy && <Spinner inline />}Apply Plan
            </button>
          </div>
        </Floating>
      )}

      {scansModalUser && (
        <Floating title={`Scan History: ${scansModalUser.username}`} onClose={() => setScansModalUser(null)}>
          {scansLoading ? (
            <Spinner />
          ) : userScans.length === 0 ? (
            <Empty title="No scans executed">This member has not launched any security scans yet.</Empty>
          ) : (
            <div className="table-wrap">
              <table className="t">
                <thead><tr><th>Target</th><th>Credits</th><th>Status</th><th>Risk Score</th><th>Date</th></tr></thead>
                <tbody>
                  {userScans.map((s) => (
                    <tr key={s.id}>
                      <td><b className="mono">{s.target}</b></td>
                      <td className="mono tabular">{s.credits_used ?? 10} cr</td>
                      <td><span className={"pill " + (s.status === "success" ? "ok" : "warn")}>{s.status}</span></td>
                      <td className="tabular" style={{ fontWeight: 600, color: (s.risk_score ?? 0) > 70 ? "var(--critical)" : "var(--accent2)" }}>
                        {s.risk_score ?? s.score ?? 0}/100
                      </td>
                      <td className="muted tabular">{new Date(s.created_at).toLocaleDateString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Floating>
      )}

      <ConfirmDialog
        open={!!confirmAction}
        title={confirmAction?.type === "delete" ? "Delete Member Permanently" : (confirmAction?.user?.is_active ? "Suspend Member" : "Activate Member")}
        message={
          confirmAction?.type === "delete"
            ? `Permanently delete member ${confirmAction.user.username} and all associated scans? This cannot be undone.`
            : confirmAction?.user
            ? `${confirmAction.user.is_active ? "Suspend" : "Re-activate"} access for ${confirmAction.user.username}?`
            : ""
        }
        confirmLabel={confirmAction?.type === "delete" ? "Delete Member" : (confirmAction?.user?.is_active ? "Suspend" : "Activate")}
        tone={confirmAction?.type === "delete" || confirmAction?.user?.is_active ? "danger" : "primary"}
        busy={confirmBusy}
        onCancel={() => setConfirmAction(null)}
        onConfirm={executeConfirmAction}
      />
    </>
  );
}
