import { useEffect, useState } from "react";
import { api } from "../api.js";
import { Icon } from "../icons.jsx";
import { ErrorBox, Field, Spinner } from "../ui.jsx";
import { createCredential, friendlyWebAuthnError, getAssertion, webauthnSupported } from "../webauthn.js";
import { errMsg } from "../util.js";

function Card({ title, sub, children }) {
  return (
    <div className="auth">
      <div className="auth-card">
        <div className="auth-brand">
          <div className="brand-mark" style={{ width: 52, height: 52, borderRadius: 14 }}>
            <img className="logo" src="./logo-mark.png" alt="Orion Security" style={{ width: 34, height: 34 }} />
          </div>
          <span className="brand-name" style={{ fontSize: 18 }}>ORION</span>
        </div>
        <h2>{title}</h2>
        {sub && <div className="sub">{sub}</div>}
        {children}
      </div>
    </div>
  );
}

function SetupWizard({ onDone }) {
  const [f, setF] = useState({ setup_token: "", organization: "", email: "", username: "", password: "", confirm: "" });
  const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  async function submit(e) {
    e.preventDefault(); setErr("");
    if (f.password !== f.confirm) { setErr("The passwords do not match."); return; }
    setBusy(true);
    try {
      await api.post("/setup", { setup_token: f.setup_token.trim(), organization: f.organization, email: f.email, username: f.username, password: f.password });
      onDone({ organization: f.organization, email: f.email.trim().toLowerCase(), username: f.username.trim().toLowerCase() });
    } catch (e2) { setErr(errMsg(e2)); } finally { setBusy(false); }
  }
  return (
    <Card title="Set up Orion" sub="Create your organization and the first Admin account.">
      <form onSubmit={submit}>
        <ErrorBox error={err} />
        <Field label="Setup token" hint="Find SETUP_TOKEN in the .env file on the server."><input className="input" value={f.setup_token} onChange={set("setup_token")} autoComplete="off" required /></Field>
        <Field label="Organization"><input className="input" value={f.organization} onChange={set("organization")} required /></Field>
        <Field label="Work email"><input className="input" type="email" value={f.email} onChange={set("email")} required /></Field>
        <Field label="Username"><input className="input" value={f.username} onChange={set("username")} autoComplete="username" required /></Field>
        <Field label="Password" hint="At least 12 characters, mixing 3 of: lowercase, uppercase, digits, symbols."><input className="input" type="password" value={f.password} onChange={set("password")} autoComplete="new-password" required /></Field>
        <Field label="Confirm password"><input className="input" type="password" value={f.confirm} onChange={set("confirm")} autoComplete="new-password" required /></Field>
        <button className="btn primary" disabled={busy}>{busy ? "Creating..." : "Create organization"}</button>
      </form>
    </Card>
  );
}

function Credentials({ pre, notice, policy, onNext, onGoRegister }) {
  const [f, setF] = useState({ account: pre.account || pre.email || pre.username || "", password: "" });
  const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  async function submit(e) {
    e.preventDefault(); setErr(""); setBusy(true);
    try {
      const d = await api.post("/auth/login", { account: f.account.trim(), password: f.password });
      onNext({ account: f.account }, d);
    } catch (e2) { setErr(errMsg(e2)); } finally { setBusy(false); }
  }
  return (
    <Card title="Sign in" sub="Step 1 of 2: your account">
      <form onSubmit={submit}>
        {policy?.maintenance_mode && <div className="banner">Platform maintenance mode is active. Scans are paused cleanly.</div>}
        {notice && <div className="ok-box">{notice}</div>}
        <ErrorBox error={err} />
        <Field label="Work email or Username">
          <input
            className="input"
            value={f.account}
            onChange={set("account")}
            autoComplete="username"
            placeholder="admin@example.com or username"
            required
            autoFocus
          />
        </Field>
        <Field label="Password">
          <input
            className="input"
            type="password"
            value={f.password}
            onChange={set("password")}
            autoComplete="current-password"
            placeholder="••••••••••••"
            required
          />
        </Field>
        <button className="btn primary" disabled={busy}>{busy ? "Checking..." : "Continue"}</button>
      </form>
      {policy?.allow_public_registration !== false ? (
        <div className="muted" style={{ marginTop: 18, textAlign: "center", fontSize: 13 }}>
          Don&apos;t have an account?{" "}
          <button type="button" className="link" onClick={onGoRegister}>
            Create an account
          </button>
        </div>
      ) : (
        <div className="faint" style={{ marginTop: 18, textAlign: "center", fontSize: 12 }}>
          Self-registration is currently disabled by platform administration.
        </div>
      )}
    </Card>
  );
}

function RegisterStep({ onDone, onGoLogin }) {
  const [f, setF] = useState({ email: "", username: "", password: "", confirm: "", organization: "" });
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });

  async function submit(e) {
    e.preventDefault();
    setErr("");
    if (f.password !== f.confirm) {
      setErr("Passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      const d = await api.post("/auth/register", {
        email: f.email.trim(),
        username: f.username.trim(),
        password: f.password,
        organization: f.organization.trim(),
      });
      onDone({ email: f.email, username: f.username }, d);
    } catch (e2) {
      setErr(errMsg(e2));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card title="Create Account" sub="Step 1 of 2: enter your details">
      <form onSubmit={submit}>
        <ErrorBox error={err} />
        <Field label="Work email">
          <input className="input" type="email" value={f.email} onChange={set("email")} placeholder="name@company.com" required autoFocus />
        </Field>
        <Field label="Username">
          <input className="input" value={f.username} onChange={set("username")} placeholder="username" required />
        </Field>
        <Field label="Organization (Optional)" hint="Leave blank to use personal workspace.">
          <input className="input" value={f.organization} onChange={set("organization")} placeholder="e.g. Acme Corp" />
        </Field>
        <Field label="Password" hint="At least 12 characters, mixing 3 of: lowercase, uppercase, digits, symbols.">
          <input className="input" type="password" value={f.password} onChange={set("password")} autoComplete="new-password" required />
        </Field>
        <Field label="Confirm password">
          <input className="input" type="password" value={f.confirm} onChange={set("confirm")} autoComplete="new-password" required />
        </Field>
        <button className="btn primary" disabled={busy}>{busy ? "Creating account..." : "Sign up"}</button>
      </form>
      <div className="muted" style={{ marginTop: 18, textAlign: "center", fontSize: 13 }}>
        Already have an account?{" "}
        <button type="button" className="link" onClick={onGoLogin}>
          Sign in
        </button>
      </div>
    </Card>
  );
}

function EmailOtpStep({ token, emailHint, onSession, onBack }) {
  const [code, setCode] = useState("");
  const [err, setErr] = useState("");
  const [info, setInfo] = useState("");
  const [busy, setBusy] = useState(false);

  async function verify(e) {
    e.preventDefault();
    setErr("");
    setInfo("");
    setBusy(true);
    try {
      const d = await api.post("/auth/mfa/email-otp", { code: code.trim() }, token);
      onSession(d);
    } catch (e2) {
      setErr(errMsg(e2));
    } finally {
      setBusy(false);
    }
  }

  async function resend() {
    setErr("");
    setInfo("");
    setBusy(true);
    try {
      await api.post("/auth/mfa/email-otp/resend", {}, token);
      setInfo("A new verification code has been sent to your email.");
    } catch (e2) {
      setErr(errMsg(e2));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card title="Check your email" sub={`We sent a 6-digit verification code to ${emailHint || "your email"}`}>
      {info && <div className="ok-box">{info}</div>}
      <ErrorBox error={err} />
      <form onSubmit={verify}>
        <Field label="Verification code (6 digits)">
          <input
            className="input"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            placeholder="123456"
            maxLength={6}
            autoFocus
            required
            style={{ letterSpacing: "5px", fontSize: "20px", textAlign: "center", fontWeight: "700" }}
          />
        </Field>
        <button className="btn primary" disabled={busy}>{busy ? "Verifying..." : "Verify and Continue"}</button>
      </form>
      <div className="spread" style={{ marginTop: 18 }}>
        <button type="button" className="link" onClick={resend} disabled={busy}>
          Didn't receive the code? Resend
        </button>
        <button type="button" className="link" onClick={onBack}>Back to sign in</button>
      </div>
    </Card>
  );
}

function MfaStep({ token, methods, onSession, onBack }) {
  const [mode, setMode] = useState(methods.includes("totp") ? "totp" : "recovery");
  const [code, setCode] = useState(""); const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const canFace = methods.includes("webauthn") && webauthnSupported();
  async function run(fn) {
    setErr(""); setBusy(true);
    try { onSession(await fn()); } catch (e) { setErr(e && e.status ? errMsg(e) : friendlyWebAuthnError(e)); } finally { setBusy(false); }
  }
  const useFace = () => run(async () => {
    const options = await api.post("/auth/mfa/webauthn/begin", {}, token);
    const credential = await getAssertion(options);
    return api.post("/auth/mfa/webauthn/complete", { credential }, token);
  });
  const useCode = (e) => { e.preventDefault(); run(() => api.post(mode === "totp" ? "/auth/mfa/totp" : "/auth/mfa/recovery", { code }, token)); };
  return (
    <Card title="Verify it's you" sub="Step 2 of 2: second factor">
      <ErrorBox error={err} />
      {methods.includes("webauthn") && !canFace && <div className="note">FaceID / device login needs a secure connection (https) and a supported browser. Use your authenticator code instead.</div>}
      {canFace && (
        <div className="methods">
          <button className="btn" onClick={useFace} disabled={busy}><Icon name="face" size={22} /> Use FaceID / Windows Hello / security key</button>
        </div>
      )}
      <form onSubmit={useCode}>
        <Field label={mode === "totp" ? "6-digit code from your authenticator app" : "Recovery code"}>
          <input className="input" value={code} onChange={(e) => setCode(e.target.value)} inputMode={mode === "totp" ? "numeric" : "text"}
                 autoComplete="one-time-code" placeholder={mode === "totp" ? "123456" : "xxxxx-xxxxx"} autoFocus={!canFace} required />
        </Field>
        <button className="btn primary" disabled={busy}>{busy ? "Verifying..." : "Verify"}</button>
      </form>
      <div className="spread" style={{ marginTop: 14 }}>
        {methods.includes("totp") && (
          <button className="link" onClick={() => { setMode(mode === "totp" ? "recovery" : "totp"); setCode(""); setErr(""); }}>
            {mode === "totp" ? "Use a recovery code" : "Use authenticator code"}
          </button>
        )}
        <button className="link" onClick={onBack}>Back to sign in</button>
      </div>
    </Card>
  );
}

function EnrollStep({ token, onSession, onBack }) {
  const [mode, setMode] = useState(""); const [totp, setTotp] = useState(null);
  const [code, setCode] = useState(""); const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const canFace = webauthnSupported();
  async function guard(fn) {
    setErr(""); setBusy(true);
    try { await fn(); } catch (e) { setErr(e && e.status !== undefined ? errMsg(e) : friendlyWebAuthnError(e)); } finally { setBusy(false); }
  }
  const startTotp = () => guard(async () => { setTotp(await api.post("/mfa/totp/begin", {}, token)); setMode("totp"); });
  const confirmTotp = (e) => { e.preventDefault(); guard(async () => onSession(await api.post("/mfa/totp/confirm", { code }, token))); };
  const startFace = () => guard(async () => {
    const options = await api.post("/mfa/webauthn/register/begin", {}, token);
    const credential = await createCredential(options);
    onSession(await api.post("/mfa/webauthn/register/complete", { credential, name: "FaceID / device" }, token));
  });
  return (
    <Card title="Secure your account" sub="Orion requires a second factor for everyone. Choose one to set up now.">
      <ErrorBox error={err} />
      {mode === "" && (
        <div className="methods">
          {canFace && <button className="btn" onClick={startFace} disabled={busy}><Icon name="face" size={22} /> FaceID / Windows Hello / security key</button>}
          <button className="btn" onClick={startTotp} disabled={busy}><Icon name="key" size={22} /> Authenticator app (Google Authenticator, Microsoft Authenticator, ...)</button>
          {!canFace && <div className="hint">FaceID / device login appears here when Orion is opened over https on a supported browser.</div>}
        </div>
      )}
      {mode === "totp" && totp && (
        <form onSubmit={confirmTotp}>
          <div className="note">Add a new account in your authenticator app and enter this key (or open the link on your phone):</div>
          <div className="secret" data-testid="totp-secret">{totp.secret}</div>
          <div style={{ textAlign: "center", marginBottom: 12 }}><a href={totp.otpauth_uri}>Open in authenticator app</a></div>
          <Field label="6-digit code from the app"><input className="input" value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" required autoFocus /></Field>
          <button className="btn primary" disabled={busy}>{busy ? "Checking..." : "Turn on 2FA"}</button>
        </form>
      )}
      <div style={{ marginTop: 14 }}><button className="link" onClick={mode ? () => { setMode(""); setErr(""); } : onBack}>{mode ? "Choose another method" : "Back to sign in"}</button></div>
    </Card>
  );
}

function RecoveryCodes({ codes, onContinue }) {
  const [saved, setSaved] = useState(false);
  const text = codes.join("\n");
  const copy = () => navigator.clipboard && navigator.clipboard.writeText(text);
  function download() {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([`Orion recovery codes (each works once)\n\n${text}\n`], { type: "text/plain" }));
    a.download = "orion-recovery-codes.txt"; a.click();
  }
  return (
    <Card title="Save your recovery codes" sub="If you lose your phone or device, each code lets you sign in once. They are shown only now.">
      <div className="codes">{codes.map((c) => <code key={c}>{c}</code>)}</div>
      <div className="row" style={{ marginBottom: 14 }}>
        <button className="btn small" onClick={copy}>Copy</button><button className="btn small" onClick={download}><Icon name="download" size={14} /> Download</button>
      </div>
      <label className="check" style={{ marginBottom: 14 }}><input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} /> I have stored these codes somewhere safe.</label>
      <button className="btn primary" disabled={!saved} onClick={onContinue}>Continue to Orion</button>
    </Card>
  );
}

export function ForcedPasswordChange({ onDone }) {
  const [f, setF] = useState({ current: "", next: "", confirm: "" });
  const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  async function submit(e) {
    e.preventDefault(); setErr("");
    if (f.next !== f.confirm) { setErr("The new passwords do not match."); return; }
    setBusy(true);
    try { onDone(await api.post("/auth/change-password", { current_password: f.current, new_password: f.next })); }
    catch (e2) { setErr(errMsg(e2)); } finally { setBusy(false); }
  }
  return (
    <Card title="Choose a new password" sub="Your administrator gave you a temporary password. Replace it to continue.">
      <form onSubmit={submit}>
        <ErrorBox error={err} />
        <Field label="Temporary password"><input className="input" type="password" value={f.current} onChange={set("current")} autoComplete="current-password" required /></Field>
        <Field label="New password" hint="At least 12 characters, mixing 3 of: lowercase, uppercase, digits, symbols."><input className="input" type="password" value={f.next} onChange={set("next")} autoComplete="new-password" required /></Field>
        <Field label="Confirm new password"><input className="input" type="password" value={f.confirm} onChange={set("confirm")} autoComplete="new-password" required /></Field>
        <button className="btn primary" disabled={busy}>{busy ? "Saving..." : "Save and continue"}</button>
      </form>
    </Card>
  );
}

/** onDone(accessToken, mustChangePassword) is called once BOTH factors passed. */
export default function Login({ onDone }) {
  const [stage, setStage] = useState("loading");
  const [pre, setPre] = useState({ organization: "", email: "", username: "" });
  const [notice, setNotice] = useState("");
  const [tok, setTok] = useState("");
  const [methods, setMethods] = useState([]);
  const [emailHint, setEmailHint] = useState("");
  const [session, setSession] = useState(null);
  const [policy, setPolicy] = useState({ allow_public_registration: true, maintenance_mode: false });

  useEffect(() => {
    const isRegister = window.location.hash.includes("register");
    Promise.all([
      api.get("/setup/status").catch(() => ({ initialized: true })),
      api.get("/platform/public-policy").catch(() => ({ allow_public_registration: true, maintenance_mode: false })),
    ]).then(([s, pol]) => {
      const nextPol = {
        allow_public_registration: pol?.allow_public_registration !== false,
        maintenance_mode: !!pol?.maintenance_mode,
      };
      setPolicy(nextPol);
      if (!s.initialized) setStage("setup");
      else if (isRegister && nextPol.allow_public_registration) setStage("register");
      else setStage("login");
    });
  }, []);

  const toLogin = () => { setTok(""); setNotice(""); setStage("login"); };
  const toRegister = () => { setTok(""); setNotice(""); setStage("register"); };
  const finish = (data) => {
    if (data.recovery_codes) { setSession(data); setStage("codes"); }
    else onDone(data.access_token, data.must_change_password);
  };

  const handleNextAuth = (p, d) => {
    setPre(p);
    setNotice("");
    if (d.methods?.includes("email_otp")) {
      setTok(d.mfa_token);
      setEmailHint(d.email_hint || p.email || "");
      setStage("email_otp");
    } else if (d.mfa_required) {
      setTok(d.mfa_token);
      setMethods(d.methods);
      setStage("mfa");
    } else {
      setTok(d.enroll_token);
      setStage("enroll");
    }
  };

  if (stage === "loading") return <Card title="Orion"><Spinner /></Card>;
  if (stage === "setup") return <SetupWizard onDone={(p) => { setPre(p); setNotice("Organization created. Sign in with your new Admin account."); setStage("login"); }} />;
  if (stage === "register") return <RegisterStep onDone={handleNextAuth} onGoLogin={toLogin} />;
  if (stage === "email_otp") return <EmailOtpStep token={tok} emailHint={emailHint} onSession={finish} onBack={toLogin} />;
  if (stage === "mfa") return <MfaStep token={tok} methods={methods} onSession={finish} onBack={toLogin} />;
  if (stage === "enroll") return <EnrollStep token={tok} onSession={finish} onBack={toLogin} />;
  if (stage === "codes") return <RecoveryCodes codes={session.recovery_codes} onContinue={() => onDone(session.access_token, session.must_change_password)} />;

  return (
    <Credentials
      pre={pre}
      notice={notice}
      policy={policy}
      onNext={handleNextAuth}
      onGoRegister={toRegister}
    />
  );
}
