import { useEffect, useState } from "react";
import { api } from "../api.js";
import { useApp } from "../context.jsx";
import { Icon } from "../icons.jsx";
import { ErrorBox, Field, Floating, Spinner } from "../ui.jsx";
import { errMsg, fmtDuration } from "../util.js";

const STATEMENT = "I confirm that I am authorized to perform security testing on this target and that its owner permits it.";

function Plan({ scan }) {
  return (
    <>
      <ol className="steps" style={{ marginBottom: 16 }}>
        {scan.plan.steps.map((s, i) => (
          <li key={s.id}>
            <span className="n">{i + 1}</span>
            <div>
              <b>{s.title}</b> <span className="faint mono">({s.tool})</span>
              <div className="muted" style={{ fontSize: 12.5, marginTop: 2 }}>{s.description}</div>
            </div>
          </li>
        ))}
      </ol>
      {scan.kind === "network" && scan.plan?.options && (
        <div className="muted" style={{ fontSize: 13, marginBottom: 12 }}>
          Checks the {scan.plan.options.top_ports} most common TCP ports per host. Plan source: {scan.plan.source === "ai" ? "AI advisor" : "Orion rules"}.
          {scan.plan.note && <> Note: {scan.plan.note}</>}
        </div>
      )}
    </>
  );
}

function aggressionProfile(mins) {
  if (mins >= 22) {
    return {
      label: "Maximum Aggressive",
      pill: "critical",
      desc: "Up to 16 AI Deep Hunter hypothesis rounds, 45 JS bundles, 38 Arjun params, and full 28-route Playwright Chromium DOM XSS auditing.",
    };
  }
  if (mins >= 12) {
    return {
      label: "High Aggression",
      pill: "warn",
      desc: "Extended AI hypothesis hunting (~72% budget), 35 JS bundles, 30 Arjun params, JWT key confusion, GraphQL & Mass Assignment probes.",
    };
  }
  return {
    label: "Balanced Deep AI",
    pill: "ok",
    desc: "Headless Chromium DOM XSS verification, JWT asymmetric key confusion, SQLi/IDOR fuzzing, and focused AI Deep Hunter cycles.",
  };
}

export default function NewScan({ onClose, onStarted }) {
  const { user, can } = useApp();
  const [stage, setStage] = useState("type"); // type | input | authorize | review | submitted
  const [kind, setKind] = useState("");
  const [mode, setMode] = useState("standard");
  const [durationMinutes, setDurationMinutes] = useState(7);
  const [value, setValue] = useState("");
  const [name, setName] = useState("");
  const [decision, setDecision] = useState(null);
  const [scan, setScan] = useState(null);
  const [confirmed, setConfirmed] = useState(false);
  const [note, setNote] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [sub, setSub] = useState(null);

  useEffect(() => {
    api.get("/platform/my-subscription").then(setSub).catch(() => {});
  }, []);

  const pricing = sub?.pricing || {};
  const netCost = Number(pricing.network_scan_credits ?? 5);
  const stdCost = Number(pricing.standard_scan_credits ?? 10);
  const advBase = Number(pricing.advanced_base_credits ?? 4);
  const advPerMin = Number(pricing.advanced_credits_per_min ?? 3);
  const minMins = Number(pricing.min_advanced_minutes ?? 7);
  const maxMins = Number(pricing.max_advanced_minutes ?? 30);

  const clampedMins = Math.max(minMins, Math.min(maxMins, Number(durationMinutes) || minMins));
  const estimatedCost = kind === "network" ? netCost : mode === "advanced" ? (advBase + clampedMins * advPerMin) : stdCost;
  const isUnlimited = !!sub?.is_super_admin || (sub?.credits_limit ?? 0) >= 999999;
  const remainingCredits = sub?.credits_remaining ?? null;
  const insufficientCredits = !isUnlimited && remainingCredits !== null && estimatedCost > remainingCredits;
  const aggr = aggressionProfile(clampedMins);

  const back = stage === "input" ? () => setStage("type") : stage === "authorize" ? () => setStage("input") : stage === "review" ? () => setStage("input") : undefined;

  async function createScan() {
    const payload = { kind, value, name, mode };
    if (kind === "web" && mode === "advanced") {
      payload.duration_minutes = clampedMins;
    }
    const s = await api.post("/scans", payload);
    setScan(s);
    setStage("review");
  }

  async function check(e) {
    e && e.preventDefault();
    setErr("");
    setBusy(true);
    try {
      const d = await api.post("/targets/check-scope", { kind, value });
      setDecision(d);
      if (d.allowed) await createScan();
      else setStage("authorize");
    } catch (e2) {
      setErr(errMsg(e2));
    } finally {
      setBusy(false);
    }
  }

  async function authorize(e) {
    e.preventDefault();
    setErr("");
    setBusy(true);
    try {
      const t = await api.post("/targets", { kind, value, name: "", include_subdomains: false, i_am_authorized: true, note });
      if (t.status === "approved") {
        await createScan();
      } else {
        setMsg("Your authorization request was recorded. An Admin must approve this public target before scanning can start.");
        setStage("submitted");
      }
    } catch (e2) {
      setErr(errMsg(e2));
    } finally {
      setBusy(false);
    }
  }

  async function approve() {
    setErr("");
    setBusy(true);
    try {
      await api.post(`/scans/${scan.id}/approve`);
      onStarted(scan.id);
    } catch (e2) {
      setErr(errMsg(e2));
    } finally {
      setBusy(false);
    }
  }

  async function discard() {
    try {
      if (scan) await api.post(`/scans/${scan.id}/cancel`);
    } catch {
      /* ignore if already closed */
    }
    onClose();
  }

  const registrable = decision && decision.normalized && /not registered/i.test(decision.reason);
  const isPublic = decision && decision.scope_class === "public";

  return (
    <Floating
      title="New Security Scan"
      size={stage === "type" ? "medium" : "narrow"}
      onClose={stage === "review" ? discard : onClose}
      onBack={back}
      actions={
        sub && (
          <span className={"pill " + (isUnlimited ? "warn" : (remainingCredits || 0) >= 25 ? "ok" : "critical")}>
            <Icon name="zap" size={12} />
            {isUnlimited ? "Unlimited Credits" : `${remainingCredits} Credits Left`}
          </span>
        )
      }
    >
      <ErrorBox error={err} />

      {stage === "type" && (
        <>
          <p className="muted" style={{ marginTop: 0, marginBottom: 16 }}>Select the target surface to assess:</p>
          <div className="typecards">
            <button type="button" className="typecard" onClick={() => { setKind("network"); setMode("standard"); setStage("input"); }}>
              <div className="typecard-head">
                <Icon name="network" size={24} />
                <span className="pill">{netCost} Credits</span>
              </div>
              <b>Network Infrastructure</b>
              <span>IP ranges or CIDRs, device enumeration, open TCP ports, and service banners.</span>
            </button>
            <button type="button" className="typecard" onClick={() => { setKind("web"); setMode("standard"); setStage("input"); }}>
              <div className="typecard-head">
                <Icon name="globe" size={24} />
                <span className="pill info">{stdCost} Credits</span>
              </div>
              <b>Web &amp; AI Pipeline</b>
              <span>5-phase assessment with Katana, Nuclei, SQLMap, Dalfox, and 150s AI Deep Hunter.</span>
            </button>
            <button
              type="button"
              className="typecard"
              onClick={() => {
                setKind("web");
                setMode("advanced");
                setDurationMinutes((prev) => Math.max(minMins, Math.min(maxMins, prev)));
                setStage("input");
              }}
            >
              <div className="typecard-head">
                <Icon name="zap" size={24} />
                <span className="pill ok">Deep AI</span>
              </div>
              <b>Advanced Deep Audit</b>
              <span>Custom {minMins}–{maxMins}m aggressive Chromium DOM XSS, JWT/GraphQL fuzzing, and deep AI Hunt ({advBase + minMins * advPerMin}+ credits).</span>
            </button>
          </div>
        </>
      )}

      {stage === "input" && (
        <form onSubmit={check}>
          {kind === "network" ? (
            <Field label="Network CIDR or device IP" hint="Single host (192.168.1.15) or CIDR subnet (192.168.1.0/24).">
              <input className="input" value={value} onChange={(e) => setValue(e.target.value)} placeholder="192.168.1.0/24" autoFocus required />
            </Field>
          ) : (
            <Field label="Website URL or hostname" hint="Example: https://app.example.com">
              <input className="input" value={value} onChange={(e) => setValue(e.target.value)} placeholder="https://app.example.com" autoFocus required />
            </Field>
          )}
          <Field label="Scan label (optional)">
            <input className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={80} placeholder="Q4 Production Perimeter" />
          </Field>

          {kind === "web" && mode === "advanced" && (
            <div className="panel subtle" style={{ padding: 14, marginBottom: 14 }}>
              <div className="spread" style={{ marginBottom: 8 }}>
                <b style={{ fontSize: 13 }}>Aggressive Audit Duration</b>
                <span className={"pill " + aggr.pill}>{aggr.label}</span>
              </div>
              <div className="row" style={{ gap: 12, alignItems: "center", marginBottom: 10 }}>
                <input
                  type="range"
                  className="range-slider"
                  aria-label="Advanced scan duration in minutes"
                  min={minMins}
                  max={maxMins}
                  value={clampedMins}
                  onChange={(e) => setDurationMinutes(Number(e.target.value))}
                  style={{ flex: 1 }}
                />
                <span className="mono pill info" style={{ minWidth: 68, justifyContent: "center" }}>{clampedMins} min</span>
              </div>
              <div className="chips" style={{ marginBottom: 10 }}>
                {[7, 12, 20, 30]
                  .filter((p) => p >= minMins && p <= maxMins)
                  .map((p) => (
                    <button
                      type="button"
                      key={p}
                      className={"chip" + (clampedMins === p ? " active" : "")}
                      onClick={() => setDurationMinutes(p)}
                    >
                      {p}m · {advBase + p * advPerMin}cr
                    </button>
                  ))}
              </div>
              <div className="muted" style={{ fontSize: 12, lineHeight: "17px" }}>{aggr.desc}</div>
              <div className="spread" style={{ marginTop: 10, paddingTop: 10, borderTop: "1px solid var(--border)", fontSize: 12 }}>
                <span className="muted">AI Deep Hunter Allocation</span>
                <b className="mono">~{Math.round((clampedMins * 60 * 0.72) / 60)}m ({Math.round(clampedMins * 60 * 0.72)}s)</b>
              </div>
            </div>
          )}

          <div className="note spread" style={{ marginBottom: 12 }}>
            <div>
              <b>Assessment Cost</b>
              <div className="muted" style={{ fontSize: 12 }}>
                {mode === "advanced" ? `${advBase} base + (${clampedMins}m x ${advPerMin}/min)` : kind === "network" ? "Network discovery flat rate" : "Standard Web & AI flat rate"}
              </div>
            </div>
            <div style={{ textAlign: "right" }}>
              <b className="mono" style={{ fontSize: 15, color: insufficientCredits ? "var(--critical)" : "var(--accent2)" }}>
                {estimatedCost} Credits
              </b>
              {!isUnlimited && remainingCredits !== null && (
                <div className="faint tabular" style={{ fontSize: 11 }}>{remainingCredits} available</div>
              )}
            </div>
          </div>

          {insufficientCredits && (
            <div className="err" role="alert">
              Not enough scan credits ({remainingCredits} available, {estimatedCost} required). Reduce audit duration or request an upgrade.
            </div>
          )}

          <button type="submit" className="btn primary block" disabled={busy || insufficientCredits}>
            {busy && <Spinner inline />}
            {busy ? "Checking scope..." : "Check target and prepare plan"}
          </button>
        </form>
      )}

      {stage === "authorize" && decision && (
        <div>
          <div className="banner">{decision.reason}</div>
          {registrable && can("targets:manage") && (
            <form onSubmit={authorize}>
              <p className="muted" style={{ marginTop: 0 }}>
                Register <b className="mono">{decision.normalized}</b> as an authorized target ({decision.scope_class === "public" ? "public surface" : "internal network"}).
              </p>
              <label className="check" style={{ marginBottom: 16 }}>
                <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
                <span>{STATEMENT}</span>
              </label>
              <Field
                label={isPublic ? "Authorization reference (required)" : "Authorization note (optional)"}
                hint={isPublic ? "Include contract, ticket ID, or owner verification (15+ characters)." : "Example: Corporate internal staging subnet."}
              >
                <textarea className="input" rows={3} value={note} onChange={(e) => setNote(e.target.value)} />
              </Field>
              <button type="submit" className="btn primary block" disabled={busy || !confirmed}>
                {busy && <Spinner inline />}
                {busy ? "Saving..." : "Confirm authorization and continue"}
              </button>
            </form>
          )}
          {registrable && !can("targets:manage") && <p className="muted">Ask an Admin or Security Analyst to authorize this target.</p>}
          {!registrable && <p className="muted">Manage target authorizations under Assets &amp; Scope.</p>}
        </div>
      )}

      {stage === "review" && scan && (
        <div>
          <p style={{ marginTop: 0 }}>
            Execution plan for <b className="mono">{scan.target}</b>. Nothing runs until approved.
          </p>
          <Plan scan={scan} />
          <div className="note" style={{ marginBottom: 12 }}>
            Estimated duration: <b className="mono">{fmtDuration(scan.estimated_seconds)}</b> · Credit charge: <b className="mono">{scan.credits_cost ?? estimatedCost} Credits</b>
            {scan.mode === "advanced" ? " (Aggressive Advanced Deep Audit)" : ""}.
            {user?.email ? ` A completion email notification will be dispatched to ${user.email}.` : " A completion notification will be emailed upon finish."}
          </div>
          <div className="note">Read-only verification checks only. Every scan action is recorded in the audit log.</div>
          <div className="row" style={{ justifyContent: "flex-end" }}>
            <button type="button" className="btn ghost" onClick={discard} disabled={busy}>Cancel</button>
            <button type="button" className="btn primary" onClick={approve} disabled={busy}>
              {busy && <Spinner inline />}
              {busy ? "Starting..." : "Approve and start scan"}
            </button>
          </div>
        </div>
      )}

      {stage === "submitted" && (
        <div>
          <div className="ok-box">{msg}</div>
          <button type="button" className="btn primary block" onClick={onClose}>Close</button>
        </div>
      )}
    </Floating>
  );
}
