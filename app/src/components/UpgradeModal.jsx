import { useEffect, useState } from "react";
import { api } from "../api.js";
import { Icon } from "../icons.jsx";
import { ErrorBox, Floating, Spinner } from "../ui.jsx";
import { errMsg } from "../util.js";

const SUPPORT_EMAIL = "badsectors4u@gmail.com";

export default function UpgradeModal({ onClose, currentPlanId }) {
  const [plans, setPlans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState("");

  useEffect(() => {
    api.get("/platform/plans")
      .then((data) => { setPlans(Array.isArray(data) ? data : []); setErr(""); })
      .catch((e) => setErr(errMsg(e)))
      .finally(() => setLoading(false));
  }, []);

  return (
    <Floating title="Subscription Plans & Credit Quotas" size="wide" onClose={onClose}>
      <p className="muted" style={{ marginTop: 0, marginBottom: 16 }}>
        Credits power every scan mode proportionally: Network Discovery (5 credits), Standard Web &amp; AI (10 credits), or custom 7–30 min Aggressive Deep Audits (4 base + 3 credits/min).
      </p>

      <ErrorBox error={err} />

      {loading ? (
        <Spinner />
      ) : (
        <div className="grid-4" style={{ alignItems: "stretch" }}>
          {plans.map((p) => {
            const normCurrent = (currentPlanId || "free").toLowerCase();
            const isCurrent = p.id.toLowerCase() === normCurrent || (normCurrent === "advanced" && p.id === "free");
            const credits = Number(p.credits_limit ?? p.scan_limit ?? 100);
            const estStandard = credits >= 999999 ? "Unlimited" : `~${Math.floor(credits / 10)} Standard / ${Math.floor(credits / 25)} Deep`;

            return (
              <div
                key={p.id}
                className="panel"
                style={{
                  display: "flex",
                  flexDirection: "column",
                  justifyContent: "space-between",
                  borderColor: isCurrent ? "var(--border-strong)" : undefined,
                  background: isCurrent ? "var(--panel2)" : "var(--bg)",
                }}
              >
                <div>
                  <div className="spread" style={{ marginBottom: 8 }}>
                    <span className="pill info" style={{ textTransform: "uppercase" }}>{p.id}</span>
                    {isCurrent && <span className="pill ok">Active Plan</span>}
                  </div>
                  <h3 style={{ fontSize: 18, marginBottom: 4 }}>{p.name}</h3>
                  <div className="tabular" style={{ fontSize: 28, fontWeight: 600, margin: "12px 0 8px" }}>
                    ${p.price_monthly} <span className="muted" style={{ fontSize: 13, fontWeight: 400 }}>/ mo</span>
                  </div>
                  <p className="muted" style={{ fontSize: 12.5, minHeight: 38, margin: "0 0 16px" }}>
                    {p.description}
                  </p>

                  <div style={{ padding: 12, borderRadius: 8, background: "var(--panel)", border: "1px solid var(--border)", marginBottom: 16, fontSize: 12 }}>
                    <div className="spread" style={{ marginBottom: 4 }}>
                      <span className="muted">Monthly Credits</span>
                      <b className="tabular">{credits >= 999999 ? "Unlimited" : `${credits.toLocaleString()} credits`}</b>
                    </div>
                    <div className="spread" style={{ marginBottom: 4 }}>
                      <span className="muted">Capacity</span>
                      <b className="tabular" style={{ fontSize: 11 }}>{estStandard}</b>
                    </div>
                    <div className="spread">
                      <span className="muted">Engines</span>
                      <b className="tabular">{p.features?.engines?.includes("all") ? "All 19 + Browser" : `${p.features?.engines?.length || 4} Engines`}</b>
                    </div>
                  </div>

                  <ul style={{ listStyle: "none", padding: 0, margin: "0 0 20px", fontSize: 12.5, display: "flex", flexDirection: "column", gap: 8 }}>
                    <li className="row" style={{ color: p.features?.deep_hunter ? "var(--text)" : "var(--faint)" }}>
                      <Icon name="check" size={14} style={{ color: p.features?.deep_hunter ? "var(--ok)" : "var(--faint)" }} />
                      <span>AI Deep Hunter ({p.features?.max_advanced_minutes || 30}m max)</span>
                    </li>
                    <li className="row" style={{ color: p.features?.attack_graph ? "var(--text)" : "var(--faint)" }}>
                      <Icon name="check" size={14} style={{ color: p.features?.attack_graph ? "var(--ok)" : "var(--faint)" }} />
                      <span>Interactive Attack Topology</span>
                    </li>
                    <li className="row" style={{ color: p.features?.ai_copilot ? "var(--text)" : "var(--faint)" }}>
                      <Icon name="check" size={14} style={{ color: p.features?.ai_copilot ? "var(--ok)" : "var(--faint)" }} />
                      <span>AI Security Copilot</span>
                    </li>
                    <li className="row" style={{ color: p.features?.export_pdf ? "var(--text)" : "var(--faint)" }}>
                      <Icon name="check" size={14} style={{ color: p.features?.export_pdf ? "var(--ok)" : "var(--faint)" }} />
                      <span>Executive PDF Reports</span>
                    </li>
                  </ul>
                </div>

                <div>
                  {isCurrent ? (
                    <button type="button" className="btn small block" disabled>
                      <Icon name="check-circle" size={14} /> Current Plan
                    </button>
                  ) : (
                    <a
                      href={`mailto:${SUPPORT_EMAIL}?subject=Orion%20Plan%20Upgrade%20Request%20to%20${encodeURIComponent(p.name)}`}
                      className="btn primary small block"
                      style={{ textDecoration: "none" }}
                    >
                      Request Upgrade
                    </a>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      <div className="note spread" style={{ marginTop: 20, marginBottom: 0 }}>
        <div>
          <b style={{ color: "var(--text)" }}>Need top-up credit packs or on-premise enterprise clusters?</b>
          <div className="muted" style={{ marginTop: 2 }}>Contact the BadSectors platform administration team for instant bonus credit allocation.</div>
        </div>
        <a href={`mailto:${SUPPORT_EMAIL}?subject=Orion%20Enterprise%20Credits%20Inquiry`} className="btn small">
          Contact Admin
        </a>
      </div>
    </Floating>
  );
}
