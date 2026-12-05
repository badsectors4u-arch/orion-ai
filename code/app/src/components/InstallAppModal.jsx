import { useEffect, useState } from "react";
import { Icon } from "../icons.jsx";
import { getPwaState, subscribePwa, triggerNativeInstall } from "../pwa.js";
import { Floating } from "../ui.jsx";

export default function InstallAppModal({ onClose }) {
  const [pwa, setPwa] = useState(getPwaState);
  const [tab, setTab] = useState(() => (pwa.platform.isIOS ? "ios" : pwa.platform.isAndroid ? "android" : "desktop"));
  const [statusMsg, setStatusMsg] = useState("");

  useEffect(() => subscribePwa(setPwa), []);

  async function handleNativeInstall() {
    setStatusMsg("");
    const res = await triggerNativeInstall();
    if (res?.outcome === "accepted") {
      setStatusMsg("Orion AI has been added to your device applications.");
    } else if (res?.outcome === "dismissed") {
      setStatusMsg("Install prompt dismissed. You can install anytime using the browser steps below.");
    }
  }

  return (
    <Floating title="Install Orion as a Desktop or Mobile App" size="wide" onClose={onClose}>
      <div className="panel" style={{ marginBottom: 14, display: "flex", gap: 16, alignItems: "center", flexWrap: "wrap", background: "linear-gradient(135deg, rgba(168,85,247,.12), rgba(59,130,246,.08))" }}>
        <div
          style={{
            width: 58,
            height: 58,
            borderRadius: 14,
            background: "var(--surface-2, #101627)",
            border: "1px solid rgba(168,85,247,.35)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            flexShrink: 0,
            overflow: "hidden",
          }}
        >
          <img src="./icon-192.png" alt="Orion App Icon" style={{ width: 48, height: 48, borderRadius: 10 }} />
        </div>
        <div style={{ flex: 1, minWidth: 220 }}>
          <div className="row" style={{ gap: 8, marginBottom: 4 }}>
            <b style={{ fontSize: 15 }}>Orion AI Security Workspace</b>
            <span className={"pill " + (pwa.installed ? "ok" : "info")}>
              {pwa.installed ? "Installed App" : pwa.canNativePrompt ? "Ready for 1-Click Install" : pwa.platform.label}
            </span>
          </div>
          <p className="muted" style={{ margin: 0, fontSize: 13 }}>
            Launch Orion in a standalone native window on Windows, macOS, Linux, Android, or iOS without browser tabs — faster navigation, dedicated taskbar/dock icon, and offline-ready shell.
          </p>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {pwa.installed ? (
            <span className="pill ok" style={{ padding: "8px 12px" }}>
              <Icon name="check-circle" size={15} /> Running / Installed
            </span>
          ) : pwa.canNativePrompt ? (
            <button type="button" className="btn primary" onClick={handleNativeInstall}>
              <Icon name="install-app" size={16} /> Install App Now
            </button>
          ) : (
            <span className="pill info" style={{ padding: "8px 12px" }}>
              <Icon name="install-app" size={15} /> Use browser menu below
            </span>
          )}
        </div>
      </div>

      {statusMsg && (
        <div className="ok-box" style={{ marginBottom: 14 }}>
          {statusMsg}
        </div>
      )}

      <div className="tabs" role="tablist" aria-label="Platform install instructions" style={{ marginBottom: 14 }}>
        <button type="button" className={tab === "desktop" ? "active" : ""} onClick={() => setTab("desktop")}>
          <Icon name="monitor" size={14} /> Desktop (Windows / macOS / Linux)
        </button>
        <button type="button" className={tab === "android" ? "active" : ""} onClick={() => setTab("android")}>
          <Icon name="smartphone" size={14} /> Android
        </button>
        <button type="button" className={tab === "ios" ? "active" : ""} onClick={() => setTab("ios")}>
          <Icon name="smartphone" size={14} /> iPhone &amp; iPad (iOS)
        </button>
      </div>

      {tab === "desktop" && (
        <div className="grid-2" style={{ gap: 14 }}>
          <div className="panel">
            <h4 style={{ marginTop: 0, marginBottom: 8 }}>Google Chrome / Microsoft Edge / Brave</h4>
            <ol style={{ margin: 0, paddingLeft: 18, color: "var(--muted)", fontSize: 13, lineHeight: 1.7 }}>
              <li>Look at the right side of the browser address bar for the <b>Install Orion AI</b> icon (<Icon name="install-app" size={13} />).</li>
              <li>Or open the browser menu (<b>&#8942;</b> / <b>&#8943;</b>) &rarr; <b>Save and share</b> / <b>Apps</b> &rarr; <b>Install Orion Security Assessment</b>.</li>
              <li>Click <b>Install</b>. Orion opens immediately as a dedicated Desktop Application pinned to your Start Menu, Taskbar, or macOS Dock.</li>
            </ol>
          </div>
          <div className="panel">
            <h4 style={{ marginTop: 0, marginBottom: 8 }}>Included Desktop App Capabilities</h4>
            <ul style={{ margin: 0, paddingLeft: 18, color: "var(--muted)", fontSize: 13, lineHeight: 1.7 }}>
              <li>Clean frameless window with full dark/light SOC theme.</li>
              <li>Full-screen Attack Chain Maps, Network Topology &amp; PDF exports.</li>
              <li>Auto-updates seamlessly whenever new AI hunter engines deploy.</li>
            </ul>
          </div>
        </div>
      )}

      {tab === "android" && (
        <div className="panel">
          <h4 style={{ marginTop: 0, marginBottom: 8 }}>Install on Android (Chrome / Edge / Samsung Internet)</h4>
          <ol style={{ margin: 0, paddingLeft: 18, color: "var(--muted)", fontSize: 13, lineHeight: 1.7 }}>
            <li>Tap the <b>Install App Now</b> button above if highlighted, or tap the browser menu (<b>&#8942;</b>) at the top-right.</li>
            <li>Select <b>Add to Home screen</b> &rarr; <b>Install app</b>.</li>
            <li>Orion appears alongside your native mobile apps with its own launcher icon and full-screen viewport.</li>
          </ol>
        </div>
      )}

      {tab === "ios" && (
        <div className="panel">
          <h4 style={{ marginTop: 0, marginBottom: 8 }}>Install on iPhone &amp; iPad (Safari)</h4>
          <ol style={{ margin: 0, paddingLeft: 18, color: "var(--muted)", fontSize: 13, lineHeight: 1.7 }}>
            <li>Open <b>orion1.me/app</b> in <b>Safari</b>.</li>
            <li>Tap the <b>Share</b> button at the bottom toolbar (square with upward arrow).</li>
            <li>Scroll down and tap <b>Add to Home Screen</b>, then tap <b>Add</b>.</li>
            <li>Launch Orion directly from your Home Screen like a native iOS app.</li>
          </ol>
        </div>
      )}
    </Floating>
  );
}
