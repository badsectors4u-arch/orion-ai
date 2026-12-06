import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api.js";
import { Icon } from "../icons.jsx";
import { CopyButton } from "../pages/shared.jsx";
import { ErrorBox, Spinner } from "../ui.jsx";
import { errMsg } from "../util.js";

const QUICK_PROMPTS = [
  "What is the highest priority vulnerability to remediate?",
  "Provide parameterized SQL injection protection code",
  "How do I prevent API key leaks in client JavaScript?",
  "Recommend strict Content-Security-Policy directives",
];

const ROAM_WAYPOINTS = [
  { x: 22, y: 20, label: "Scanning executive header & posture score..." },
  { x: 64, y: 24, label: "Inspecting severity exposure & risk indicators..." },
  { x: 76, y: 52, label: "Examining exploit vectors & CVSS metrics..." },
  { x: 38, y: 66, label: "Verifying captured request & response proof..." },
  { x: 24, y: 42, label: "Correlating attack path & remediation fixes..." },
  { x: 54, y: 44, label: "Synthesizing Ghost AI screen verdict..." },
];

function computeGhostMood(screenContext, roaming) {
  if (roaming) return "scanning";
  if (!screenContext) return "calm";
  if (screenContext.kind === "finding") {
    const sev = String(screenContext.severity || "").toLowerCase();
    if (sev === "critical") return "scared";
    if (sev === "high") return "worried";
    return "calm";
  }
  if (screenContext.kind === "scan_report") {
    const c = screenContext.counts || {};
    const total = ["critical", "high", "medium", "low", "info"].reduce((a, k) => a + (c[k] || 0), 0);
    const risk = Number(screenContext.riskScore ?? 0);
    if ((c.critical || 0) >= 1 || total >= 10 || risk >= 70) return "scared";
    if ((c.high || 0) >= 2 || total >= 5 || risk >= 40) return "worried";
  }
  return "calm";
}

function buildFallbackScreenAnalysis(sc) {
  if (!sc) return "Open a Scan Report or Vulnerability Dossier so I can inspect its telemetry.";
  if (sc.kind === "finding") {
    const sev = String(sc.severity || "medium").toUpperCase();
    const score = sc.cvssScore != null ? Number(sc.cvssScore).toFixed(1) : "N/A";
    return (
      `Screen Inspection — Vulnerability Dossier\n` +
      `• Issue: ${sc.title}\n` +
      `• Severity / CVSS: ${sev} (CVSS ${score}) · ${sc.cweId || sc.cve || "CWE-200"}\n` +
      `• Target Endpoint: ${sc.fullTargetUrl || sc.asset || "N/A"} (${sc.method || "GET"})\n\n` +
      `Why it matters: This finding exposes an exploitable weakness directly on the assessed surface. ` +
      `${sc.nvdIntel?.kev_listed ? "CISA KEV flags this CVE as actively exploited in real-world attacks. " : ""}` +
      `Review Tab 2 (Proof of Concept & Screenshots) to replay the exact HTTP request, then apply the remediation steps:\n` +
      `${sc.remediation ? sc.remediation.split("\n").slice(0, 3).map((l) => `  - ${l}`).join("\n") : "  - Validate input strictly, enforce least-privilege access controls, and deploy hardened headers."}`
    );
  }
  const c = sc.counts || {};
  const total = ["critical", "high", "medium", "low", "info"].reduce((a, k) => a + (c[k] || 0), 0);
  const topList = (sc.findings || []).slice(0, 4).map((f) => `  - [${String(f.severity || "").toUpperCase()}] ${f.title}`).join("\n");
  const recs = sc.aiAnalysis?.top_recommendations?.slice(0, 3).map((r) => `  - ${r}`).join("\n");
  return (
    `Screen Inspection — Scan Report (${sc.name || sc.target})\n` +
    `• Posture Score: ${sc.score ?? "N/A"}/100 | Risk Score: ${sc.riskScore ?? "N/A"}/100\n` +
    `• Total Findings (${total}): ${c.critical || 0} Critical, ${c.high || 0} High, ${c.medium || 0} Medium, ${c.low || 0} Low\n` +
    (topList ? `\nTop Findings Detected:\n${topList}\n` : "") +
    (sc.aiAnalysis?.summary ? `\nExecutive Summary: ${sc.aiAnalysis.summary}\n` : "") +
    (recs ? `\nPriority Next Actions:\n${recs}` : "\nPriority Next Actions:\n  - Remediate Critical and High findings first, then re-run verification scans.")
  );
}

/** Alive animated Ghost mascot reacting dynamically to risk mood and magnifying-glass screen inspection. */
function GhostMascot({ size = 62, eyeOffset = { x: 0, y: 0 }, blink = false, mood = "calm" }) {
  const isScared = mood === "scared";
  const isWorried = mood === "worried";
  const isScanning = mood === "scanning";
  const gradId = `orion-ghost-body-${mood}`;
  const glowId = `orion-ghost-glow-${mood}`;

  const colors = isScared
    ? ["#FDBA74", "#F97316", "#DC2626", "rgba(229, 72, 77, 0.55)"]
    : isWorried
    ? ["#FDE047", "#F59E0B", "#D97706", "rgba(249, 115, 22, 0.45)"]
    : ["#9CF22C", "#7FD81C", "#5EB90A", "rgba(127, 216, 28, 0.45)"];

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 96 96"
      className="ghost-svg"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={gradId} x1="0%" y1="0%" x2="10%" y2="100%">
          <stop offset="0%" stopColor={colors[0]} />
          <stop offset="55%" stopColor={colors[1]} />
          <stop offset="100%" stopColor={colors[2]} />
        </linearGradient>
        <filter id={glowId} x="-35%" y="-35%" width="170%" height="170%">
          <feDropShadow dx="0" dy="4" stdDeviation="4.5" floodColor={colors[3]} floodOpacity="0.8" />
        </filter>
      </defs>

      <g filter={`url(#${glowId})`}>
        {/* Left & right hands */}
        <path
          d={isScared ? "M 16 44 C 7 37, 5 46, 13 52 C 17 55, 20 50, 19 46 Z" : "M 16 54 C 7 50, 5 59, 13 64 C 17 66, 20 62, 19 57 Z"}
          fill={colors[1]}
          className="ghost-hand-l"
        />
        <path
          d={isScared ? "M 70 44 C 79 37, 81 46, 73 52 C 69 55, 66 50, 67 46 Z" : "M 70 54 C 79 50, 81 59, 73 64 C 69 66, 66 62, 67 57 Z"}
          fill={colors[1]}
          className="ghost-hand-r"
        />

        {/* Ghost Body */}
        <path
          d="M 22 30
             C 22 14, 64 14, 64 30
             L 66 72
             C 66 77, 60 80, 56 76
             C 53 73, 49 79, 44 79
             C 39 79, 35 73, 32 76
             C 27 80, 20 77, 20 72 Z"
          fill={`url(#${gradId})`}
        />

        {/* Dark green beanie cap & pom-pom */}
        <path
          d="M 21 24 C 24 11, 62 11, 65 24 L 68 27 C 68 29, 64 30, 58 29 C 47 28, 36 28, 25 29 C 20 30, 18 28, 19 26 Z"
          fill={isScared ? "#7F1D1D" : isWorried ? "#78350F" : "#14632C"}
        />
        <rect x="21" y="13" width="44" height="10" rx="5" fill={isScared ? "#991B1B" : isWorried ? "#92400E" : "#177836"} />
        <circle cx="67" cy="25" r="5.2" fill="#EF4444" />
        <circle cx="65.5" cy="23.5" r="1.5" fill="#FCA5A5" />

        {/* Sweat drop when worried or scared */}
        {(isScared || isWorried) && (
          <path
            d="M 60 32 C 60 32, 65 38, 63.5 41.5 C 62.5 43.5, 57.5 43.5, 56.5 41.5 C 55 38, 60 32, 60 32 Z"
            fill="#60A5FA"
            stroke="#DBEAFE"
            strokeWidth="1"
            className="ghost-sweat"
          />
        )}

        {/* Worried / Scared Eyebrows */}
        {(isScared || isWorried) && (
          <>
            <path d="M 27 36 L 39 33" stroke="#1E293B" strokeWidth="2.6" strokeLinecap="round" />
            <path d="M 61 36 L 49 33" stroke="#1E293B" strokeWidth="2.6" strokeLinecap="round" />
          </>
        )}

        {/* Expressive Eyes */}
        <g transform={blink && !isScared ? "translate(0, 44) scale(1, 0.14) translate(0, -44)" : undefined} style={{ transition: "transform 90ms ease" }}>
          <circle cx="35" cy="44" r={isScared ? 8.6 : 7.5} fill="#FFFFFF" />
          <circle cx="53" cy="44" r={isScared ? 8.6 : 7.5} fill="#FFFFFF" />
          <circle cx={35 + eyeOffset.x} cy={44 + eyeOffset.y} r={isScared ? 2.4 : 3.4} fill="#0F172A" />
          <circle cx={53 + eyeOffset.x} cy={44 + eyeOffset.y} r={isScared ? 2.4 : 3.4} fill="#0F172A" />
          <circle cx={33.8 + eyeOffset.x} cy={42.5 + eyeOffset.y} r="1.1" fill="#FFFFFF" />
          <circle cx={51.8 + eyeOffset.x} cy={42.5 + eyeOffset.y} r="1.1" fill="#FFFFFF" />
        </g>

        {/* Expressive Mouth */}
        {isScared ? (
          <ellipse cx="44" cy="61" rx="5.5" ry="7" fill="#1E293B" stroke="#7F1D1D" strokeWidth="1.5" />
        ) : isWorried ? (
          <path
            d="M 33 61 Q 38 57 44 61 T 55 61"
            fill="none"
            stroke="#451A03"
            strokeWidth="3"
            strokeLinecap="round"
          />
        ) : (
          <path
            d="M 35 58 Q 44 65 53 58"
            fill="none"
            stroke="#0F4D1C"
            strokeWidth="3.2"
            strokeLinecap="round"
          />
        )}
      </g>

      {/* Magnifying Glass (enlarged & glowing during interactive screen inspection) */}
      <g
        transform={isScanning ? "translate(46, 36) scale(1.45)" : "translate(56, 40)"}
        opacity={isScanning ? 1 : 0.88}
      >
        {isScanning && (
          <circle cx="9" cy="9" r="11" fill="rgba(95, 168, 255, 0.18)" stroke="#5FA8FF" strokeWidth="1.4" className="ghost-lens-ring" />
        )}
        <circle cx="9" cy="9" r="7.5" fill={isScanning ? "rgba(95, 168, 255, 0.28)" : "rgba(15, 23, 42, 0.25)"} stroke={isScanning ? "#93C5FD" : "#CBD5E1"} strokeWidth="2.2" />
        <line x1="14.5" y1="14.5" x2="21.5" y2="21.5" stroke={isScanning ? "#60A5FA" : "#CBD5E1"} strokeWidth="2.6" strokeLinecap="round" />
      </g>
    </svg>
  );
}

export default function AIAssistantWidget({ currentScanId, screenContext = null, activePage = "dashboard" }) {
  const [open, setOpen] = useState(false);
  const [blink, setBlink] = useState(false);
  const [eyeOffset, setEyeOffset] = useState({ x: 0, y: 0 });
  const btnRef = useRef(null);
  const [messages, setMessages] = useState([
    {
      role: "assistant",
      content: "Hello. I am the Orion AI Security Copilot. Open any Scan Report or Vulnerability Dossier to inspect the screen, or ask me about remediation fixes.",
    },
  ]);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState("");
  const [roaming, setRoaming] = useState(false);
  const [roamIdx, setRoamIdx] = useState(0);
  const messagesEndRef = useRef(null);

  const canAnalyzeScreen = Boolean(
    screenContext && (screenContext.kind === "scan_report" || screenContext.kind === "finding")
  );
  const mood = useMemo(() => computeGhostMood(screenContext, roaming), [screenContext, roaming]);

  useEffect(() => {
    if (open) {
      messagesEndRef.current?.scrollIntoView({ behavior: "smooth" });
    }
  }, [messages, open]);

  // Periodic natural eye blink & subtle pointer eye tracking
  useEffect(() => {
    if (open || roaming) return undefined;
    const blinkInterval = setInterval(() => {
      setBlink(true);
      setTimeout(() => setBlink(false), 150);
    }, 4200);

    const onMove = (e) => {
      const el = btnRef.current;
      if (!el) return;
      const r = el.getBoundingClientRect();
      const dx = e.clientX - (r.left + r.width / 2);
      const dy = e.clientY - (r.top + r.height / 2);
      const dist = Math.hypot(dx, dy) || 1;
      const mag = Math.min(2.3, dist / 95);
      setEyeOffset({
        x: Math.round(((dx / dist) * mag) * 10) / 10,
        y: Math.round(((dy / dist) * mag) * 10) / 10,
      });
    };

    window.addEventListener("mousemove", onMove, { passive: true });
    return () => {
      clearInterval(blinkInterval);
      window.removeEventListener("mousemove", onMove);
    };
  }, [open, roaming]);

  const send = async (overrideText) => {
    const text = (overrideText || input).trim();
    if (!text || loading) return;
    const history = messages.map((m) => ({ role: m.role, content: m.content }));
    setMessages((prev) => [...prev, { role: "user", content: text }]);
    setInput("");
    setLoading(true);
    setErr("");
    try {
      const res = await api.post("/ai/chat", {
        message: text,
        scan_id: currentScanId || screenContext?.scanId || undefined,
        history,
      });
      setMessages((prev) => [
        ...prev,
        {
          role: "assistant",
          content: res.answer || res.response || "Query processed.",
          keyPoints: res.key_points,
          suggestions: res.suggestions || res.follow_ups,
        },
      ]);
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setLoading(false);
    }
  };

  const analyzeCurrentScreen = async () => {
    if (!canAnalyzeScreen || roaming || loading) return;
    const sc = screenContext;
    const userPrompt = sc.kind === "finding"
      ? `Analyze current Vulnerability Dossier screen: [${String(sc.severity).toUpperCase()}] ${sc.title} on ${sc.fullTargetUrl || sc.asset} (${sc.cweId || sc.cve || "CWE"}, CVSS ${sc.cvssScore ?? "N/A"}). Explain the risk, exploit path, and exact fix.`
      : `Analyze current Scan Report screen for ${sc.name || sc.target}: Posture ${sc.score ?? "N/A"}/100, Risk ${sc.riskScore ?? "N/A"}/100, Counts=${JSON.stringify(sc.counts || {})}. Explain overall posture and top prioritized fixes.`;

    setOpen(false);
    setRoaming(true);
    setRoamIdx(0);
    setErr("");

    // Concurrently call AI backend while Ghost physically roams across screen waypoints
    const aiPromise = api.post("/ai/chat", {
      message: userPrompt,
      scan_id: currentScanId || sc.scanId || undefined,
      history: messages.slice(-4).map((m) => ({ role: m.role, content: m.content })),
    }).catch(() => null);

    for (let i = 0; i < ROAM_WAYPOINTS.length; i += 1) {
      setRoamIdx(i);
      await new Promise((r) => setTimeout(r, 680));
    }

    const aiRes = await aiPromise;
    setRoaming(false);
    setOpen(true);

    const label = sc.kind === "finding"
      ? `Analyze screen: ${sc.title}`
      : `Analyze screen: ${sc.name || sc.target} Report`;
    const answerText = (aiRes && (aiRes.answer || aiRes.response)) || buildFallbackScreenAnalysis(sc);

    setMessages((prev) => [
      ...prev,
      { role: "user", content: label },
      {
        role: "assistant",
        content: answerText,
        keyPoints: aiRes?.key_points,
        suggestions: aiRes?.suggestions || aiRes?.follow_ups,
      },
    ]);
  };

  const wp = ROAM_WAYPOINTS[roamIdx] || ROAM_WAYPOINTS[0];
  const moodLabel = mood === "scared" ? "CRITICAL!" : mood === "worried" ? "HIGH RISK" : null;
  const moodTooltip =
    mood === "scared"
      ? "Critical exposure detected!"
      : mood === "worried"
      ? "High-severity threats on screen"
      : canAnalyzeScreen
      ? "Inspect this report / finding"
      : "Ask Ghost AI";

  return (
    <>
      {roaming && (
        <div className="ghost-roam-stage" data-testid="ghost-roaming-overlay" aria-live="polite">
          <div className="ghost-roam-actor" style={{ left: `${wp.x}%`, top: `${wp.y}%` }}>
            <GhostMascot size={82} mood="scanning" eyeOffset={{ x: 1.5, y: 0.6 }} />
            <div className="ghost-roam-hud">{wp.label}</div>
          </div>
        </div>
      )}

      {!open && !roaming && (
        <button
          ref={btnRef}
          type="button"
          className={`global-ai-btn ghost-launcher${mood === "scared" ? " is-scared" : mood === "worried" ? " is-worried" : ""}`}
          data-mood={mood}
          onClick={() => setOpen(true)}
          title="Open AI Security Copilot"
          aria-label="Open AI Security Copilot"
        >
          {moodLabel && <span className={`ghost-mood-pill ${mood}`}>{moodLabel}</span>}
          <span className="ghost-tooltip">{moodTooltip}</span>
          <GhostMascot size={62} eyeOffset={eyeOffset} blink={blink} mood={mood} />
        </button>
      )}

      {open && (
        <section className="global-ai-card" aria-label="AI Security Copilot">
          <div className="ai-chat-head">
            <div className="row" style={{ gap: 10 }}>
              <div style={{ width: 34, height: 34, display: "flex", alignItems: "center", justifyContent: "center" }}>
                <GhostMascot size={34} mood={mood} />
              </div>
              <div>
                <div className="row" style={{ gap: 6 }}>
                  <b style={{ fontSize: 13.5 }}>Orion Ghost Copilot</b>
                  {mood === "scared" && <span className="pill sev-critical">Critical Alert</span>}
                  {mood === "worried" && <span className="pill sev-high">High Risk</span>}
                  {mood === "calm" && (currentScanId || canAnalyzeScreen) && <span className="pill ok">Screen Context</span>}
                </div>
              </div>
            </div>
            <button type="button" className="icon-btn" onClick={() => setOpen(false)} aria-label="Close AI Copilot">
              <Icon name="x" size={15} />
            </button>
          </div>

          <div style={{ padding: "8px 14px", borderBottom: "1px solid var(--border)", display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, background: "var(--surface-tint)" }}>
            <button
              type="button"
              className="btn small primary"
              style={{ flex: 1, justifyContent: "center" }}
              disabled={!canAnalyzeScreen || roaming || loading}
              onClick={analyzeCurrentScreen}
              title={canAnalyzeScreen ? "Let Ghost roam with its magnifying glass and analyze this screen" : "Open a Scan Report or Vulnerability Dossier to analyze"}
            >
              <Icon name="search" size={13} />
              {canAnalyzeScreen
                ? (screenContext.kind === "finding" ? "Analyze Vulnerability Screen" : "Analyze Scan Report Screen")
                : "Analyze Screen (Reports / Vulns Only)"}
            </button>
          </div>

          <div className="ai-chat-messages">
            {messages.map((m, i) => (
              <div key={i} className={`ai-msg ${m.role === "user" ? "user" : "bot"}`}>
                <div style={{ whiteSpace: "pre-wrap" }}>{m.content}</div>
                {m.content.includes("```") && (
                  <div style={{ marginTop: 8, display: "flex", justifyContent: "flex-end" }}>
                    <CopyButton text={m.content} label="Copy snippet" />
                  </div>
                )}
                {m.keyPoints && m.keyPoints.length > 0 && (
                  <div className="ai-keypoints">
                    {m.keyPoints.map((kp, k) => (
                      <div key={k}>• {kp}</div>
                    ))}
                  </div>
                )}
                {m.suggestions && m.suggestions.length > 0 && (
                  <div className="ai-suggestions">
                    {m.suggestions.map((s, si) => (
                      <button type="button" key={si} className="chip" onClick={() => send(s)}>
                        {s}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            ))}
            {loading && (
              <div className="ai-msg bot row" style={{ gap: 8 }}>
                <Spinner inline />
                <span className="muted" style={{ fontSize: 12 }}>Analyzing security context...</span>
              </div>
            )}
            <ErrorBox error={err} />
            <div ref={messagesEndRef} />
          </div>

          <div className="ai-quick-bar">
            {QUICK_PROMPTS.map((p, i) => (
              <button type="button" key={i} className="chip" onClick={() => send(p)}>
                {p}
              </button>
            ))}
          </div>

          <form
            className="ai-chat-input"
            onSubmit={(e) => {
              e.preventDefault();
              send();
            }}
          >
            <input
              className="input"
              style={{ flex: 1, fontSize: 13 }}
              placeholder="Ask Orion Ghost Copilot..."
              value={input}
              onChange={(e) => setInput(e.target.value)}
              disabled={loading}
              aria-label="Ask AI Security Copilot"
            />
            <button type="submit" className="btn primary small" disabled={loading || !input.trim()} aria-label="Send message">
              <Icon name="send" size={14} />
            </button>
          </form>
        </section>
      )}
    </>
  );
}
