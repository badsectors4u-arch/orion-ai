import { useState } from "react";
import { api } from "../api.js";
import { Icon } from "../icons.jsx";
import { Empty, ErrorBox, PageHeader, Panel, Spinner } from "../ui.jsx";
import { errMsg } from "../util.js";

const SAMPLES = ["test@gmail.com", "admin@company.com", "security@target.com"];

export default function ThreatIntel() {
  const [email, setEmail] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState("");

  const check = async (targetEmail) => {
    const e = (targetEmail || email).trim();
    if (!e || !e.includes("@")) {
      setErr("Enter a valid email address to query breach exposure.");
      return;
    }
    setEmail(e);
    setLoading(true);
    setErr("");
    try {
      const data = await api.post("/threats/breach-check", { email: e });
      if (data?.error) setErr(data.error);
      setResult(data);
    } catch (exc) {
      setErr(errMsg(exc));
    } finally {
      setLoading(false);
    }
  };

  const score = result?.risk_score ?? 0;
  const scoreColor = score >= 80 ? "var(--critical)" : score >= 50 ? "var(--high)" : score >= 20 ? "var(--medium)" : "var(--ok)";

  return (
    <>
      <PageHeader title="Dark Web Threat Intelligence" sub="Credential leak monitoring and compromised account exposure checks">
        <span className="pill ok">Live Intelligence Active</span>
      </PageHeader>

      <ErrorBox error={err} />

      <div className="panel" style={{ marginBottom: 16 }}>
        <h2 style={{ fontSize: 16, marginBottom: 6 }}>Query Credential Breaches</h2>
        <p className="muted" style={{ margin: "0 0 14px", fontSize: 13 }}>
          Searches indexed breach corpuses and stealer logs to detect compromised emails and exposed password classes.
        </p>

        <form className="row" onSubmit={(e) => { e.preventDefault(); check(); }}>
          <div className="search-wrap" style={{ minWidth: 260 }}>
            <span className="search-icon"><Icon name="search" size={16} /></span>
            <input
              className="input"
              placeholder="Enter email address (e.g. employee@company.com)"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              disabled={loading}
              aria-label="Email address for breach check"
            />
          </div>
          <button type="submit" className="btn primary" disabled={loading}>
            {loading ? <Spinner inline /> : <Icon name="search" size={15} />}
            Check Breaches
          </button>
        </form>

        <div className="row" style={{ marginTop: 10, fontSize: 12 }}>
          <span className="muted">Quick lookup:</span>
          {SAMPLES.map((s) => (
            <button key={s} type="button" className="btn small ghost" onClick={() => check(s)} disabled={loading}>
              {s}
            </button>
          ))}
        </div>
      </div>

      {loading && <Spinner />}

      {result && !loading && (
        <div className="stack-md">
          <div className="grid-stats">
            <div className="stat static">
              <div className="label">Exposure Score</div>
              <div className="value" style={{ color: scoreColor }}>
                {Math.round(score)}<small>/ 100</small>
              </div>
              <span className="faint" style={{ fontSize: 12 }}>Level: {result.risk_label}</span>
            </div>

            <div className="stat static">
              <div className="label">Plaintext Passwords</div>
              <div className="value" style={{ color: result.plaintext_passwords > 0 ? "var(--critical)" : "inherit" }}>
                {result.plaintext_passwords}
              </div>
              <span className="faint" style={{ fontSize: 12 }}>Exposed unencrypted</span>
            </div>

            <div className="stat static">
              <div className="label">Total Breaches</div>
              <div className="value">{result.breach_count}</div>
              <span className="faint" style={{ fontSize: 12 }}>Verified incidents</span>
            </div>

            <div className="stat static">
              <div className="label">Data Classes</div>
              <div className="value">{result.exposed_data_types?.length || 0}</div>
              <span className="faint" style={{ fontSize: 12 }}>Attribute types leaked</span>
            </div>

            <div className="stat static">
              <div className="label">Paste Exposures</div>
              <div className="value">{result.paste_count}</div>
              <span className="faint" style={{ fontSize: 12 }}>Public paste dumps</span>
            </div>
          </div>

          {result.ai_analysis && (
            <div className="panel subtle">
              <div className="spread" style={{ marginBottom: 10 }}>
                <div className="row">
                  <Icon name="shield" size={18} style={{ color: "var(--accent2)" }} />
                  <b>Threat Intelligence Assessment</b>
                </div>
                <span className="pill" style={{ color: scoreColor }}>{result.ai_analysis.threat_level}</span>
              </div>

              <h3 style={{ margin: "0 0 6px", color: scoreColor, fontSize: 15 }}>{result.ai_analysis.verdict}</h3>
              <p className="body-secondary" style={{ margin: "0 0 12px" }}>{result.ai_analysis.summary}</p>

              {result.ai_analysis.primary_threat_vector && (
                <div style={{ marginBottom: 12, fontSize: 13 }}>
                  <span className="muted">Primary Vector: </span>
                  <b>{result.ai_analysis.primary_threat_vector}</b>
                </div>
              )}

              {result.ai_analysis.remediation_checklist?.length > 0 && (
                <div>
                  <b style={{ fontSize: 13 }}>Recommended Mitigations</b>
                  <ul style={{ margin: "8px 0 0", paddingLeft: 20, fontSize: 13, lineHeight: 1.6, color: "var(--text-secondary)" }}>
                    {result.ai_analysis.remediation_checklist.map((c, i) => <li key={i}>{c}</li>)}
                  </ul>
                </div>
              )}
            </div>
          )}

          <Panel title="Breach Incident History" sub={`${result.breach_count} recorded incident(s)`}>
            {result.breaches.length === 0 ? (
              <Empty title="No breaches found">Zero known dark web credential leaks detected for {email}.</Empty>
            ) : (
              <div className="stack-sm">
                {result.breaches.map((b, idx) => (
                  <div key={idx} className="panel subtle" style={{ padding: 16 }}>
                    <div className="spread" style={{ marginBottom: 6 }}>
                      <div className="row">
                        {b.logo && (
                          <img src={b.logo} alt="" style={{ width: 26, height: 26, borderRadius: 6, objectFit: "contain", background: "#fff", padding: 2 }} />
                        )}
                        <div>
                          <b style={{ fontSize: 15 }}>{b.name}</b>
                          {b.domain && <span className="muted mono" style={{ marginLeft: 8 }}>({b.domain})</span>}
                        </div>
                      </div>
                      <span className="faint tabular" style={{ fontSize: 12 }}>Date: {b.date}</span>
                    </div>

                    {b.details && <p className="muted" style={{ margin: "4px 0 10px", fontSize: 12.5 }}>{b.details}</p>}

                    <div className="row" style={{ gap: 6 }}>
                      <span className="muted" style={{ fontSize: 11.5 }}>Exposed:</span>
                      {b.data_classes?.map((c, ci) => <span key={ci} className="pill">{c}</span>)}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      )}
    </>
  );
}
