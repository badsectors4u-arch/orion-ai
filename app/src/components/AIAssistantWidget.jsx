import { useEffect, useRef, useState } from "react";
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

/** Alive animated Lime Ghost mascot matching the floating cyber copilot character. */
function GhostMascot({ size = 62, eyeOffset = { x: 0, y: 0 }, blink = false }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 88 94"
      className="ghost-svg"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="orion-ghost-body" x1="0%" y1="0%" x2="10%" y2="100%">
          <stop offset="0%" stopColor="#9CF22C" />
          <stop offset="55%" stopColor="#7FD81C" />
          <stop offset="100%" stopColor="#5EB90A" />
        </linearGradient>
        <filter id="orion-ghost-glow" x="-30%" y="-30%" width="160%" height="160%">
          <feDropShadow dx="0" dy="4" stdDeviation="4.5" floodColor="#7FD81C" floodOpacity="0.45" />
        </filter>
      </defs>

      <g filter="url(#orion-ghost-glow)">
        {/* Left & right waving hands */}
        <path
          d="M 16 54 C 7 50, 5 59, 13 64 C 17 66, 20 62, 19 57 Z"
          fill="#8BE524"
          className="ghost-hand-l"
        />
        <path
          d="M 70 54 C 79 50, 81 59, 73 64 C 69 66, 66 62, 67 57 Z"
          fill="#8BE524"
          className="ghost-hand-r"
        />

        {/* Ghost Body with wavy bottom hem */}
        <path
          d="M 22 30
             C 22 14, 64 14, 64 30
             L 66 72
             C 66 77, 60 80, 56 76
             C 53 73, 49 79, 44 79
             C 39 79, 35 73, 32 76
             C 27 80, 20 77, 20 72 Z"
          fill="url(#orion-ghost-body)"
        />

        {/* Dark green beanie cap & glowing red pom-pom */}
        <path
          d="M 21 24 C 24 11, 62 11, 65 24 L 68 27 C 68 29, 64 30, 58 29 C 47 28, 36 28, 25 29 C 20 30, 18 28, 19 26 Z"
          fill="#14632C"
        />
        <rect x="21" y="13" width="44" height="10" rx="5" fill="#177836" />
        <circle cx="67" cy="25" r="5.2" fill="#EF4444" />
        <circle cx="65.5" cy="23.5" r="1.5" fill="#FCA5A5" />

        {/* Expressive Eyes with mouse tracking & blink */}
        <g transform={blink ? "translate(0, 44) scale(1, 0.14) translate(0, -44)" : undefined} style={{ transition: "transform 90ms ease" }}>
          <circle cx="35" cy="44" r="7.5" fill="#FFFFFF" />
          <circle cx="53" cy="44" r="7.5" fill="#FFFFFF" />
          <circle cx={35 + eyeOffset.x} cy={44 + eyeOffset.y} r="3.4" fill="#0F172A" />
          <circle cx={53 + eyeOffset.x} cy={44 + eyeOffset.y} r="3.4" fill="#0F172A" />
          <circle cx={33.8 + eyeOffset.x} cy={42.5 + eyeOffset.y} r="1.1" fill="#FFFFFF" />
          <circle cx={51.8 + eyeOffset.x} cy={42.5 + eyeOffset.y} r="1.1" fill="#FFFFFF" />
        </g>

        {/* Friendly Smile */}
        <path
          d="M 35 58 Q 44 65 53 58"
          fill="none"
          stroke="#0F4D1C"
          strokeWidth="3.2"
          strokeLinecap="round"
        />
      </g>

      {/* Subtle Magnifying Glass Accent */}
      <g transform="translate(55, 38)" opacity="0.88">
        <circle cx="9" cy="9" r="7.5" fill="rgba(15, 23, 42, 0.25)" stroke="#CBD5E1" strokeWidth="2.1" />
        <line x1="14.5" y1="14.5" x2="21" y2="21" stroke="#CBD5E1" strokeWidth="2.4" strokeLinecap="round" />
      </g>
    </svg>
  );
}

export default function AIAssistantWidget({ currentScanId }) {
  const [open, setOpen] = useState(false);
  const [blink, setBlink] = useState(false);
  const [eyeOffset, setEyeOffset] = useState({ x: 0, y: 0 });
  const btnRef = useRef(null);
  const [messages, setMessages] = useState([
    {
      role: "assistant",
      content: "Hello. I am the Orion AI Security Copilot. Ask about discovered vulnerabilities, request remediation code, or analyze attack paths.",
    },
  ]);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState("");
  const messagesEndRef = useRef(null);

  useEffect(() => {
    if (open) {
      messagesEndRef.current?.scrollIntoView({ behavior: "smooth" });
    }
  }, [messages, open]);

  // Periodic natural eye blink & subtle pointer eye tracking
  useEffect(() => {
    if (open) return undefined;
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
  }, [open]);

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
        scan_id: currentScanId || undefined,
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

  return (
    <>
      {!open && (
        <button
          ref={btnRef}
          type="button"
          className="global-ai-btn ghost-launcher"
          onClick={() => setOpen(true)}
          title="Open AI Security Copilot"
          aria-label="Open AI Security Copilot"
        >
          <span className="ghost-tooltip">Ask Ghost AI</span>
          <GhostMascot size={62} eyeOffset={eyeOffset} blink={blink} />
        </button>
      )}

      {open && (
        <section className="global-ai-card" aria-label="AI Security Copilot">
          <div className="ai-chat-head">
            <div className="row" style={{ gap: 10 }}>
              <div style={{ width: 34, height: 34, display: "flex", alignItems: "center", justifyContent: "center" }}>
                <GhostMascot size={34} />
              </div>
              <div>
                <div className="row" style={{ gap: 6 }}>
                  <b style={{ fontSize: 13.5 }}>Orion Ghost Copilot</b>
                  {currentScanId && <span className="pill ok">Scan Context</span>}
                </div>
              </div>
            </div>
            <button type="button" className="icon-btn" onClick={() => setOpen(false)} aria-label="Close AI Copilot">
              <Icon name="x" size={15} />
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
                  <div className="row" style={{ gap: 6, marginTop: 8 }}>
                    {m.keyPoints.map((kp, k) => (
                      <span key={k} className="pill info">{kp}</span>
                    ))}
                  </div>
                )}
                {m.suggestions && m.suggestions.length > 0 && (
                  <div className="row" style={{ gap: 6, marginTop: 8 }}>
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
