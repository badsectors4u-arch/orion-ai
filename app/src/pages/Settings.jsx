import { useCallback, useEffect, useState } from "react";
import { api, session } from "../api.js";
import { useApp } from "../context.jsx";
import { Icon } from "../icons.jsx";
import { ConfirmDialog, Empty, ErrorBox, Field, Floating, PageHeader, Panel, Progress, Spinner, SuccessBox } from "../ui.jsx";
import { errMsg, fmtDate } from "../util.js";
import { createCredential, friendlyWebAuthnError, webauthnSupported } from "../webauthn.js";
import UpgradeModal from "../components/UpgradeModal.jsx";

const ROLES = [["admin", "Admin"], ["analyst", "Security Analyst"], ["viewer", "Viewer / Auditor"]];
const roleLabel = (r) => (ROLES.find((x) => x[0] === r) || [r, r])[1];

function Appearance() {
  const { theme, setTheme } = useApp();
  return (
    <Panel title="Appearance" sub="Select the interface theme for this browser">
      <div className="row">
        <button type="button" className={"btn" + (theme === "dark" ? " primary" : "")} onClick={() => setTheme("dark")} aria-pressed={theme === "dark"}>
          <Icon name="moon" size={16} /> Dark mode
        </button>
        <button type="button" className={"btn" + (theme === "light" ? " primary" : "")} onClick={() => setTheme("light")} aria-pressed={theme === "light"}>
          <Icon name="sun" size={16} /> Light mode
        </button>
      </div>
    </Panel>
  );
}

function ChangePassword() {
  const [f, setF] = useState({ cur: "", next: "", confirm: "" });
  const [err, setErr] = useState("");
  const [ok, setOk] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault();
    setErr("");
    setOk("");
    if (f.next !== f.confirm) {
      setErr("The new passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      const d = await api.post("/auth/change-password", { current_password: f.cur, new_password: f.next });
      session.set(d.access_token);
      setOk("Password updated. Other active sessions were signed out.");
      setF({ cur: "", next: "", confirm: "" });
    } catch (e2) {
      setErr(errMsg(e2));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Panel title="Password" sub="At least 12 characters mixing 3 of: lowercase, uppercase, digits, symbols">
      <form onSubmit={submit} style={{ maxWidth: 400 }}>
        <ErrorBox error={err} />
        <SuccessBox message={ok} />
        <Field label="Current password"><input className="input" type="password" value={f.cur} onChange={(e) => setF({ ...f, cur: e.target.value })} autoComplete="current-password" required /></Field>
        <Field label="New password"><input className="input" type="password" value={f.next} onChange={(e) => setF({ ...f, next: e.target.value })} autoComplete="new-password" required /></Field>
        <Field label="Confirm new password"><input className="input" type="password" value={f.confirm} onChange={(e) => setF({ ...f, confirm: e.target.value })} autoComplete="new-password" required /></Field>
        <button type="submit" className="btn primary" disabled={busy}>
          {busy && <Spinner inline />}{busy ? "Saving..." : "Change password"}
        </button>
      </form>
    </Panel>
  );
}

function TwoFactor() {
  const [st, setSt] = useState(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [totp, setTotp] = useState(null);
  const [code, setCode] = useState("");

  const load = useCallback(() => api.get("/mfa/status").then(setSt).catch((e) => setErr(errMsg(e))), []);
  useEffect(() => { load(); }, [load]);

  async function guard(fn) {
    setErr("");
    setBusy(true);
    try { await fn(); await load(); }
    catch (e) { setErr(e && e.status !== undefined ? errMsg(e) : friendlyWebAuthnError(e)); }
    finally { setBusy(false); }
  }

  const addDevice = () => guard(async () => {
    const options = await api.post("/mfa/webauthn/register/begin");
    const credential = await createCredential(options);
    await api.post("/mfa/webauthn/register/complete", { credential, name: "Passkey / device" });
  });
  const removeDevice = (id) => guard(() => api.del(`/mfa/webauthn/${id}`));
  const startTotp = () => guard(async () => setTotp(await api.post("/mfa/totp/begin")));
  const confirmTotp = (e) => {
    e.preventDefault();
    guard(async () => {
      await api.post("/mfa/totp/confirm", { code });
      setTotp(null);
      setCode("");
    });
  };

  return (
    <Panel title="Two-factor authentication" sub="Required for every Orion workspace account">
      <ErrorBox error={err} />
      {!st ? <Spinner /> : (
        <>
          <dl className="kv" style={{ marginBottom: 16 }}>
            <dt>Authenticator app</dt><dd>{st.totp ? "Configured" : "Not set up"}</dd>
            <dt>Recovery codes left</dt><dd className="tabular">{st.recovery_codes_left}</dd>
          </dl>
          {st.webauthn.length > 0 && (
            <div className="table-wrap" style={{ marginBottom: 14 }}>
              <table className="t">
                <thead><tr><th>Passkey / Device</th><th>Added</th><th>Last used</th><th /></tr></thead>
                <tbody>
                  {st.webauthn.map((d) => (
                    <tr key={d.id}>
                      <td>{d.name}</td>
                      <td className="muted tabular">{fmtDate(d.created_at)}</td>
                      <td className="muted tabular">{d.last_used ? fmtDate(d.last_used) : "never"}</td>
                      <td style={{ textAlign: "right" }}>
                        <button type="button" className="btn small danger" disabled={busy} onClick={() => removeDevice(d.id)}>Remove</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="row">
            {webauthnSupported()
              ? <button type="button" className="btn" disabled={busy} onClick={addDevice}><Icon name="face" size={16} /> Add FaceID / Passkey</button>
              : <span className="hint">Passkeys require HTTPS and a supported browser.</span>}
            {!st.totp && !totp && (
              <button type="button" className="btn" disabled={busy} onClick={startTotp}><Icon name="key" size={16} /> Set up authenticator app</button>
            )}
          </div>
          {totp && (
            <form onSubmit={confirmTotp} style={{ marginTop: 16, maxWidth: 400 }}>
              <div className="note">Add this secret key in your authenticator app and enter the 6-digit code shown.</div>
              <div className="secret">{totp.secret}</div>
              <Field label="6-digit code"><input className="input" value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" required /></Field>
              <button type="submit" className="btn primary" disabled={busy}>{busy && <Spinner inline />}Enable authenticator</button>
            </form>
          )}
        </>
      )}
    </Panel>
  );
}

function AddUser({ onClose, onDone }) {
  const [f, setF] = useState({ email: "", username: "", password: "", role: "analyst" });
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault(); setErr(""); setBusy(true);
    try { await api.post("/users", f); onDone(); onClose(); } catch (e2) { setErr(errMsg(e2)); } finally { setBusy(false); }
  }

  return (
    <Floating title="Add user" size="narrow" onClose={onClose}>
      <form onSubmit={submit}>
        <ErrorBox error={err} />
        <Field label="Work email"><input className="input" type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} required autoFocus /></Field>
        <Field label="Username"><input className="input" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} required /></Field>
        <Field label="Role">
          <select className="input" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>
            {ROLES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
        </Field>
        <Field label="Temporary password" hint="The user must change this on first sign-in and enroll 2FA.">
          <input className="input" type="text" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} autoComplete="off" required />
        </Field>
        <button type="submit" className="btn primary block" disabled={busy}>{busy && <Spinner inline />}{busy ? "Creating..." : "Create user"}</button>
      </form>
    </Floating>
  );
}

function ResetPassword({ user, onClose, onDone }) {
  const [pw, setPw] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault(); setErr(""); setBusy(true);
    try { await api.post(`/users/${user.id}/reset-password`, { new_password: pw }); onDone(); onClose(); }
    catch (e2) { setErr(errMsg(e2)); }
    finally { setBusy(false); }
  }

  return (
    <Floating title={`Reset password: ${user.username}`} size="narrow" onClose={onClose}>
      <form onSubmit={submit}>
        <ErrorBox error={err} />
        <Field label="New temporary password" hint="Revokes active sessions; user must set a new password at next sign-in.">
          <input className="input" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="off" required autoFocus />
        </Field>
        <button type="submit" className="btn primary block" disabled={busy}>{busy && <Spinner inline />}Reset password</button>
      </form>
    </Floating>
  );
}

function Users() {
  const { user: me } = useApp();
  const [rows, setRows] = useState(null);
  const [err, setErr] = useState("");
  const [add, setAdd] = useState(false);
  const [reset, setReset] = useState(null);
  const [mfaTarget, setMfaTarget] = useState(null);
  const [mfaBusy, setMfaBusy] = useState(false);

  const load = useCallback(() => api.get("/users").then(setRows).catch((e) => setErr(errMsg(e))), []);
  useEffect(() => { load(); }, [load]);

  async function patch(u, body) {
    setErr("");
    try { await api.patch(`/users/${u.id}`, body); load(); } catch (e) { setErr(errMsg(e)); }
  }

  async function confirmResetMfa() {
    if (!mfaTarget) return;
    setMfaBusy(true); setErr("");
    try {
      await api.post(`/users/${mfaTarget.id}/reset-mfa`);
      setMfaTarget(null);
      load();
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setMfaBusy(false);
    }
  }

  return (
    <Panel
      title="Users and roles"
      sub="Manage role permissions and account access"
      actions={<button type="button" className="btn primary small" onClick={() => setAdd(true)}><Icon name="plus" size={14} /> Add user</button>}
    >
      <ErrorBox error={err} />
      {!rows ? (err ? null : <Spinner />) : rows.length === 0 ? <Empty title="No users" /> : (
        <div className="table-wrap">
          <table className="t">
            <thead><tr><th>User</th><th>Role</th><th>Status</th><th>Last sign-in</th><th /></tr></thead>
            <tbody>
              {rows.map((u) => (
                <tr key={u.id}>
                  <td>
                    <b>{u.username}</b>{u.id === me.id && <span className="faint"> (you)</span>}
                    <div className="faint">{u.email}</div>
                  </td>
                  <td>
                    <select className="input" style={{ width: 170 }} value={u.role} onChange={(e) => patch(u, { role: e.target.value })} aria-label={`Role of ${u.username}`}>
                      {ROLES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                    </select>
                  </td>
                  <td>
                    {u.is_active ? <span className="pill approved">Active</span> : <span className="pill revoked">Disabled</span>}
                    {u.must_change_password && <div className="faint" style={{ fontSize: 11 }}>Password change required</div>}
                  </td>
                  <td className="muted tabular">{u.last_login ? fmtDate(u.last_login) : "never"}</td>
                  <td>
                    <div className="row" style={{ justifyContent: "flex-end" }}>
                      <button type="button" className="btn small" onClick={() => setReset(u)}>Reset password</button>
                      <button type="button" className="btn small" onClick={() => setMfaTarget(u)}>Reset 2FA</button>
                      {u.id !== me.id && (
                        <button type="button" className={"btn small" + (u.is_active ? " danger" : "")} onClick={() => patch(u, { is_active: !u.is_active })}>
                          {u.is_active ? "Disable" : "Enable"}
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {add && <AddUser onClose={() => setAdd(false)} onDone={load} />}
      {reset && <ResetPassword user={reset} onClose={() => setReset(null)} onDone={load} />}
      <ConfirmDialog
        open={!!mfaTarget}
        title="Reset Two-Factor Authentication"
        message={mfaTarget ? `Remove all enrolled 2FA methods for ${mfaTarget.username}? They will be required to enroll a new factor on next sign-in.` : ""}
        confirmLabel="Reset 2FA"
        busy={mfaBusy}
        onCancel={() => setMfaTarget(null)}
        onConfirm={confirmResetMfa}
      />
    </Panel>
  );
}

function AiEngineSettings() {
  const { user, refresh } = useApp();
  const [provider, setProvider] = useState(user.ai_provider || "cloud");
  const [apiKey, setApiKey] = useState("");
  const [model, setModel] = useState(user.ai_model || "deepseek/deepseek-v4.1-flash");
  const [baseUrl, setBaseUrl] = useState(user.ai_base_url || "");
  const [showKey, setShowKey] = useState(false);
  const [busy, setBusy] = useState(false);
  const [ok, setOk] = useState("");
  const [err, setErr] = useState("");

  const save = async (e) => {
    e && e.preventDefault();
    setBusy(true);
    setErr("");
    setOk("");
    try {
      await api.post("/auth/ai-settings", { provider, api_key: apiKey, base_url: baseUrl, model });
      setOk("AI engine configuration updated.");
      setApiKey("");
      refresh();
    } catch (exc) {
      setErr(errMsg(exc));
    } finally {
      setBusy(false);
    }
  };

  const activeProviderLabel =
    user.ai_provider === "local_ollama" || user.ai_provider === "ollama"
      ? "Local Ollama"
      : user.ai_provider === "custom"
      ? "Custom BYOK"
      : "Cloud Managed";

  return (
    <Panel title="AI Security Engine & BYOK" sub="Configure the model powering AI Deep Hunter, Ghost Analyst, and attack path synthesis">
      <ErrorBox error={err} />
      <SuccessBox message={ok} />

      <form onSubmit={save} className="stack-md">
        <div className="panel subtle spread" style={{ flexWrap: "wrap", gap: 10 }}>
          <div>
            <div className="row" style={{ gap: 8 }}>
              <b>Configured Engine:</b>
              <span className="pill ok">{activeProviderLabel} · {user.ai_model || "deepseek/deepseek-v4.1-flash"}</span>
            </div>
            <div className="muted" style={{ fontSize: 12.5, marginTop: 4 }}>
              Supports platform cloud inference, BYOK OpenAI-compatible endpoints, and local air-gapped Ollama.
            </div>
          </div>
          <div className="chips">
            <button
              type="button"
              className={"chip" + (provider === "cloud" ? " active" : "")}
              onClick={() => { setProvider("cloud"); setModel("deepseek/deepseek-v4.1-flash"); setBaseUrl(""); }}
            >
              Cloud Preset
            </button>
            <button
              type="button"
              className={"chip" + (provider === "custom" ? " active" : "")}
              onClick={() => { setProvider("custom"); setModel("gpt-4o-mini"); setBaseUrl("https://openrouter.ai/api/v1"); }}
            >
              OpenRouter BYOK
            </button>
            <button
              type="button"
              className={"chip" + (provider === "local_ollama" || provider === "ollama" ? " active" : "")}
              onClick={() => { setProvider("local_ollama"); setModel("llama3.1"); setBaseUrl("http://127.0.0.1:11434/v1"); }}
            >
              Local Ollama
            </button>
          </div>
        </div>

        <div className="grid-2">
          <Field label="AI Provider Mode" style={{ marginBottom: 0 }}>
            <select className="input" value={provider === "ollama" ? "local_ollama" : provider} onChange={(e) => setProvider(e.target.value)}>
              <option value="cloud">Cloud Default (Managed DeepSeek V4.1 Flash)</option>
              <option value="custom">Custom Provider / BYOK (OpenRouter, OpenAI, Groq)</option>
              <option value="local_ollama">Local Offline Engine (Ollama)</option>
            </select>
          </Field>

          <Field label="Model Identifier" hint="Example: deepseek/deepseek-v4.1-flash, gpt-4o, llama3" style={{ marginBottom: 0 }}>
            <input className="input" value={model} onChange={(e) => setModel(e.target.value)} required />
          </Field>
        </div>

        {provider !== "cloud" && (
          <div className="grid-2">
            <Field label="API Key / Token" hint="Stored server-side; leave empty to keep existing key.">
              <div className="row">
                <input
                  className="input"
                  type={showKey ? "text" : "password"}
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder="sk-..."
                  style={{ flex: 1 }}
                />
                <button type="button" className="btn small" onClick={() => setShowKey(!showKey)}>
                  {showKey ? "Hide" : "Show"}
                </button>
              </div>
            </Field>

            <Field label="Base URL (Optional)" hint="Example: https://openrouter.ai/api/v1 or http://127.0.0.1:11434/v1">
              <input className="input" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder="https://api.openai.com/v1" />
            </Field>
          </div>
        )}

        <div>
          <button type="submit" className="btn primary" disabled={busy}>
            {busy ? <Spinner inline /> : <Icon name="bot" size={15} />}
            Save AI Settings
          </button>
        </div>
      </form>
    </Panel>
  );
}

function SubscriptionAndQuotas() {
  const { user } = useApp();
  const [sub, setSub] = useState(null);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState("");
  const [showUpgrade, setShowUpgrade] = useState(false);

  useEffect(() => {
    api.get("/platform/my-subscription")
      .then((d) => { setSub(d); setErr(""); })
      .catch((e) => setErr(errMsg(e)))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <Panel title="Subscription & Credit Quotas" sub="Current commercial plan, monthly credit allowance, and enabled modules">
        <Spinner />
      </Panel>
    );
  }

  const isSuper = user?.is_super_admin;
  const planName = sub?.plan_name || (isSuper ? "Platform SuperAdmin" : "Free Starter");
  const creditsUsed = sub?.credits_used ?? sub?.scans_used ?? 0;
  const creditsLimit = sub?.credits_limit ?? sub?.scan_limit ?? (isSuper ? 999999 : 100);
  const unlimited = isSuper || creditsLimit >= 999999;
  const remaining = unlimited ? "Unlimited" : (sub?.credits_remaining ?? Math.max(0, creditsLimit - creditsUsed));
  const bonus = sub?.bonus_credits ?? sub?.bonus_scans ?? 0;
  const pct = unlimited ? 10 : Math.min(100, Math.round((creditsUsed / (creditsLimit || 1)) * 100));
  const pricing = sub?.pricing || {};

  return (
    <Panel
      title="Subscription & Credit Quotas"
      sub="Commercial licensing tier, monthly scan credit ledger, and enabled capabilities"
      actions={
        !isSuper && (
          <button type="button" className="btn primary small" onClick={() => setShowUpgrade(true)}>
            <Icon name="pricing" size={14} /> View Plans &amp; Upgrade
          </button>
        )
      }
    >
      <ErrorBox error={err} />

      <div className="grid-3" style={{ marginBottom: 16 }}>
        <div className="stat static">
          <div className="spread">
            <span className="label">Active Plan</span>
            <span className="pill ok">Active</span>
          </div>
          <div style={{ fontSize: 20, fontWeight: 600, color: "var(--accent2)", marginTop: 8 }}>{planName}</div>
          <div className="muted" style={{ fontSize: 12.5, marginTop: 4 }}>
            {isSuper ? "Platform ownership tier" : `$${sub?.price_monthly || 0} / month`}
          </div>
        </div>

        <div className="stat static">
          <div className="spread">
            <span className="label">Monthly Credits</span>
            <span className="tabular" style={{ fontSize: 12, color: unlimited || remaining > 0 ? "var(--ok)" : "var(--critical)", fontWeight: 600 }}>
              {unlimited ? "Unlimited" : `${Number(remaining).toLocaleString()} left`}
            </span>
          </div>
          <div className="tabular" style={{ fontSize: 20, fontWeight: 600, marginTop: 8 }}>
            {unlimited ? "Unlimited" : `${creditsUsed.toLocaleString()} / ${creditsLimit.toLocaleString()} cr`}
          </div>
          {!unlimited && (
            <div style={{ marginTop: 10 }}>
              <Progress value={pct} status={pct > 85 ? "failed" : ""} />
            </div>
          )}
        </div>

        <div className="stat static">
          <div className="label">Admin Bonus Credits</div>
          <div className="tabular" style={{ fontSize: 20, fontWeight: 600, color: bonus > 0 ? "var(--ok)" : "var(--text)", marginTop: 8 }}>
            {bonus > 0 ? `+${bonus.toLocaleString()} cr` : "0 bonus"}
          </div>
          <div className="muted" style={{ fontSize: 12.5, marginTop: 4 }}>
            {bonus > 0 ? "Granted by platform administration" : "Standard monthly credit balance"}
          </div>
        </div>
      </div>

      <div className="panel subtle spread" style={{ gap: 16, fontSize: 12.5, flexWrap: "wrap", marginBottom: 12 }}>
        <span className="row" style={{ gap: 6 }}>
          <Icon name="check" size={14} style={{ color: "var(--ok)" }} />
          <span><b>Engines:</b> {isSuper || sub?.features?.engines?.includes("all") ? "All 19 + Chromium Browser" : "Core Suite + Chromium"}</span>
        </span>
        <span className="row" style={{ gap: 6 }}>
          <Icon name={isSuper || sub?.features?.deep_hunter ? "check" : "lock"} size={14} style={{ color: isSuper || sub?.features?.deep_hunter ? "var(--ok)" : "var(--faint)" }} />
          <span><b>Deep Hunter:</b> {isSuper || sub?.features?.deep_hunter ? "Included" : "Upgrade Required"}</span>
        </span>
        <span className="row" style={{ gap: 6 }}>
          <Icon name={isSuper || sub?.features?.attack_graph ? "check" : "lock"} size={14} style={{ color: isSuper || sub?.features?.attack_graph ? "var(--ok)" : "var(--faint)" }} />
          <span><b>Attack Graph:</b> {isSuper || sub?.features?.attack_graph ? "Enabled" : "Upgrade Required"}</span>
        </span>
        <span className="row" style={{ gap: 6 }}>
          <Icon name="check" size={14} style={{ color: "var(--ok)" }} />
          <span><b>PDF Exports:</b> Included</span>
        </span>
      </div>

      <div className="note" style={{ marginBottom: 0 }}>
        <b>Credit Consumption Guide:</b> Network Discovery = <b>{pricing.network_scan_credits ?? 5} credits</b> · Standard Web &amp; AI = <b>{pricing.standard_scan_credits ?? 10} credits</b> · Advanced Deep Audit = <b>{pricing.advanced_base_credits ?? 4} + {pricing.advanced_credits_per_min ?? 3}/min</b> ({pricing.min_advanced_minutes ?? 7}–{pricing.max_advanced_minutes ?? 30} min).
      </div>

      {showUpgrade && <UpgradeModal currentPlanId={user.plan} onClose={() => setShowUpgrade(false)} />}
    </Panel>
  );
}

export default function Settings() {
  const { user } = useApp();
  return (
    <>
      <PageHeader title="Settings & AI Config" sub={`${user.username} · ${roleLabel(user.role)} · ${user.organization || "Personal workspace"}`} />
      <div className="stack-md" style={{ maxWidth: 1040 }}>
        <SubscriptionAndQuotas />
        <AiEngineSettings />
        <Appearance />
        <ChangePassword />
        <TwoFactor />
        {user.is_super_admin && <Users />}
      </div>
    </>
  );
}
