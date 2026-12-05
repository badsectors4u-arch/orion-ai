import { useCallback, useEffect, useMemo, useState } from "react";
import { api, session } from "./api.js";
import { AppCtx } from "./context.jsx";
import { Icon } from "./icons.jsx";
import { Spinner } from "./ui.jsx";
import Login, { ForcedPasswordChange } from "./auth/Login.jsx";
import Dashboard from "./pages/Dashboard.jsx";
import Scans from "./pages/Scans.jsx";
import NewScan from "./pages/NewScan.jsx";
import NetworkMap from "./pages/NetworkMap.jsx";
import ScanReports from "./pages/ScanReports.jsx";
import Assets from "./pages/Assets.jsx";
import Reports from "./pages/Reports.jsx";
import Settings from "./pages/Settings.jsx";
import ThreatIntel from "./pages/ThreatIntel.jsx";
import Knowledgebase from "./pages/Knowledgebase.jsx";
import PlatformManagement from "./pages/PlatformManagement.jsx";
import UpgradeModal from "./components/UpgradeModal.jsx";
import InstallAppModal from "./components/InstallAppModal.jsx";
import AIAssistantWidget from "./components/AIAssistantWidget.jsx";
import ConstellationBackground from "./components/ConstellationBackground.jsx";
import NotificationBell from "./components/NotificationBell.jsx";
import { getPwaState, subscribePwa } from "./pwa.js";
import { Navigator, viewAlerts, viewFinding, viewScan } from "./pages/shared.jsx";
import { cap } from "./util.js";

const NAV_GROUPS = [
  {
    label: "Operations",
    items: [
      ["dashboard", "Dashboard & SOC", "dashboard"],
      ["scans", "Scans & AI Pipeline", "scans"],
      ["findings", "Scan Reports", "reports"],
    ],
  },
  {
    label: "Intelligence",
    items: [
      ["map", "Network Topology", "map"],
      ["threats", "Dark Web Threat Intel", "skull"],
      ["kb", "OWASP Knowledgebase", "book"],
    ],
  },
  {
    label: "Governance",
    items: [
      ["assets", "Assets & Scope", "assets"],
      ["reports", "Executive Reports & Diff", "layers"],
      ["settings", "Settings & AI Config", "settings"],
    ],
  },
];

const PAGES = {
  dashboard: Dashboard,
  scans: Scans,
  map: NetworkMap,
  findings: ScanReports,
  threats: ThreatIntel,
  kb: Knowledgebase,
  assets: Assets,
  reports: Reports,
  settings: Settings,
  platform: PlatformManagement,
};

function initialTheme() {
  const saved = localStorage.getItem("orion.theme");
  return saved === "light" || saved === "dark" ? saved : "dark";
}
function parsePageFromHash() {
  const h = window.location.hash.replace(/^#\/?/, "").split("/")[0];
  return PAGES[h] ? h : "dashboard";
}

function parseInstallParam() {
  if (typeof window === "undefined") return false;
  return (
    window.location.search.includes("install=1") ||
    window.location.hash.includes("install=1")
  );
}

export default function App() {
  const [theme, setTheme] = useState(initialTheme);
  const [user, setUser] = useState(null);
  const [phase, setPhase] = useState(session.token ? "boot" : "login");
  const [page, setPage] = useState(parsePageFromHash);
  const [tick, setTick] = useState(0);
  const [newScan, setNewScan] = useState(false);
  const [focusScan, setFocusScan] = useState(null);
  const [activeScanId, setActiveScanId] = useState(null);
  const [screenContext, setScreenContext] = useState(null);
  const [showUpgradeModal, setShowUpgradeModal] = useState(false);
  const [showInstallModal, setShowInstallModal] = useState(parseInstallParam);
  const [pwaState, setPwaState] = useState(getPwaState);
  const [alertModal, setAlertModal] = useState(null);
  const [subSummary, setSubSummary] = useState(null);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [isMobile, setIsMobile] = useState(() => (typeof window !== "undefined" ? window.innerWidth <= 960 : false));

  useEffect(() => subscribePwa(setPwaState), []);

  useEffect(() => {
    const mq = window.matchMedia("(max-width: 960px)");
    const update = () => setIsMobile(mq.matches);
    update();
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  }, []);

  useEffect(() => {
    const onHash = () => setPage(parsePageFromHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  useEffect(() => {
    if (!drawerOpen) return undefined;
    const onKey = (e) => { if (e.key === "Escape") setDrawerOpen(false); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [drawerOpen]);

  const groups = useMemo(() => {
    if (!user?.is_super_admin) return NAV_GROUPS;
    return [
      ...NAV_GROUPS,
      {
        label: "Platform Owner",
        items: [["platform", "Platform & Members", "shield"]],
      },
    ];
  }, [user]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("orion.theme", theme);
  }, [theme]);

  const navigate = useCallback((nextPage) => {
    setPage(nextPage);
    setDrawerOpen(false);
    setActiveScanId(null);
    setScreenContext(null);
    const curRoot = window.location.hash.replace(/^#\/?/, "").split("/")[0];
    if (curRoot !== nextPage) {
      window.location.hash = "/" + nextPage;
    }
  }, []);

  const logout = useCallback(() => {
    session.set("");
    setUser(null);
    setActiveScanId(null);
    setScreenContext(null);
    setPhase("login");
  }, []);
  useEffect(() => { session.onLost(logout); }, [logout]);

  const loadMe = useCallback(async () => {
    const me = await api.get("/auth/me");
    setUser(me);
    setPhase(me.must_change_password ? "password" : "app");
    // Silently renew sliding JWT so active users stay signed in across visits and server restarts
    api.post("/auth/refresh", {})
      .then((res) => { if (res?.access_token) session.set(res.access_token); })
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (!session.token) return undefined;
    let alive = true;
    let retryTimer = null;
    const bootLoad = () => {
      loadMe().catch((err) => {
        if (!alive) return;
        // Only invalidate session on genuine 401 auth rejection — NEVER log out on 502/503 deploy restart or network blip
        if (err?.status === 401) {
          logout();
        } else {
          retryTimer = setTimeout(() => { if (alive && session.token) bootLoad(); }, 1800);
        }
      });
    };
    bootLoad();
    return () => { alive = false; if (retryTimer) clearTimeout(retryTimer); };
  }, [loadMe, logout]);

  // Periodic background keep-alive refresh every 20 minutes while workspace is open
  useEffect(() => {
    if (phase !== "app" || !session.token) return undefined;
    const iv = setInterval(() => {
      if (session.token) {
        api.post("/auth/refresh", {})
          .then((res) => { if (res?.access_token) session.set(res.access_token); })
          .catch(() => {});
      }
    }, 20 * 60 * 1000);
    return () => clearInterval(iv);
  }, [phase]);
  useEffect(() => {
    if (!user) { setSubSummary(null); return; }
    api.get("/platform/my-subscription").then(setSubSummary).catch(() => {});
  }, [user, tick]);

  const ctx = useMemo(() => ({
    user,
    theme,
    setTheme,
    toggleTheme: () => setTheme((prev) => (prev === "dark" ? "light" : "dark")),
    tick,
    logout,
    activeScanId,
    setActiveScanId,
    screenContext,
    setScreenContext,
    can: (perm) => !!user && user.permissions.includes(perm),
    refresh: () => setTick((t) => t + 1),
    openNewScan: () => { setDrawerOpen(false); setNewScan(true); },
    openScan: (id) => { setDrawerOpen(false); setFocusScan(id); setActiveScanId(id); setPage("scans"); window.location.hash = `#/scans/${id}`; },
    openReport: (id) => { setDrawerOpen(false); setFocusScan(id); setActiveScanId(id); setPage("findings"); window.location.hash = `#/findings/${id}`; },
    go: navigate,
  }), [user, theme, tick, logout, activeScanId, screenContext, navigate]);

  if (phase === "boot") return <><ConstellationBackground theme={theme} /><div className="auth"><Spinner /></div></>;
  if (phase === "login") {
    return (
      <>
        <ConstellationBackground theme={theme} />
        {!pwaState.standalone && (
          <div style={{ position: "fixed", top: 18, right: 20, zIndex: 40, display: "flex", gap: 8 }}>
            <button
              type="button"
              className="btn small"
              onClick={() => setShowInstallModal(true)}
              aria-label="Install Orion App"
            >
              <Icon name="install-app" size={15} /> {pwaState.canNativePrompt ? "Install App" : "Get Desktop / Mobile App"}
            </button>
          </div>
        )}
        <Login onDone={(token, mustChange) => { session.set(token); loadMe().catch(logout); if (mustChange) setPhase("password"); }} />
        {showInstallModal && (
          <InstallAppModal onClose={() => setShowInstallModal(false)} />
        )}
      </>
    );
  }
  if (phase === "password") {
    return (
      <>
        <ConstellationBackground theme={theme} />
        <ForcedPasswordChange onDone={(d) => { session.set(d.access_token); loadMe().catch(logout); }} />
      </>
    );
  }

  const Page = PAGES[page] || Dashboard;

  return (
    <AppCtx.Provider value={ctx}>
      <ConstellationBackground theme={theme} />
      <div className="app">
        <header className="mobile-topbar">
          <div className="row" style={{ gap: 10 }}>
            <button
              type="button"
              className="icon-btn"
              onClick={() => setDrawerOpen(true)}
              aria-label="Open navigation menu"
              aria-expanded={drawerOpen}
              aria-controls="orion-sidebar"
            >
              <Icon name="menu" size={18} />
            </button>
            <div className="brand-mark" style={{ width: 28, height: 28, borderRadius: 8 }}>
              <img src="./logo-mark.png" alt="" style={{ width: 20, height: 20 }} />
            </div>
            <b style={{ fontSize: 15, letterSpacing: "0.06em" }}>ORION</b>
          </div>
          <div className="row" style={{ gap: 8 }}>
            {!pwaState.standalone && (
              <button
                type="button"
                className="icon-btn"
                onClick={() => setShowInstallModal(true)}
                aria-label="Install Orion App"
                title="Install Desktop / Mobile App"
                style={pwaState.canNativePrompt ? { borderColor: "var(--accent2)", color: "var(--accent2)" } : undefined}
              >
                <Icon name="install-app" size={16} />
              </button>
            )}
            <NotificationBell
              onSelectAlert={(a) =>
                setAlertModal({
                  root: viewAlerts(),
                  initial: [a.type === "finding" ? viewFinding(a.finding_id) : viewScan(a.scan_id)],
                })
              }
              onViewAll={() => setAlertModal({ root: viewAlerts(), initial: [] })}
            />
            {ctx.can("scans:run") && (
              <button type="button" className="btn primary small" onClick={ctx.openNewScan}>
                <Icon name="plus" size={14} /> New scan
              </button>
            )}
          </div>
        </header>

        <div
          className={"drawer-backdrop" + (drawerOpen ? " open" : "")}
          onClick={() => setDrawerOpen(false)}
          aria-hidden="true"
        />

        <aside
          id="orion-sidebar"
          className={"sidebar" + (drawerOpen ? " open" : "")}
          aria-hidden={isMobile && !drawerOpen ? "true" : undefined}
          inert={isMobile && !drawerOpen ? "" : undefined}
        >
          <div className="spread" style={{ alignItems: "flex-start" }}>
            <div className="brand" style={{ borderBottom: 0, marginBottom: 0, flex: 1 }}>
              <div className="brand-mark">
                <img src="./logo-mark.png" alt="" />
              </div>
              <div>
                <span className="brand-name">ORION</span>
                <span className="brand-sub">Security Assessment</span>
              </div>
            </div>
            {isMobile && (
              <button type="button" className="icon-btn" onClick={() => setDrawerOpen(false)} aria-label="Close menu" style={{ marginTop: 4 }}>
                <Icon name="x" size={16} />
              </button>
            )}
          </div>
          <div style={{ borderBottom: "1px solid var(--border)", marginBottom: 14 }} />

          <nav aria-label="Main navigation">
            {groups.map((grp) => (
              <div key={grp.label} className="nav-group">
                <div className="nav-group-label">{grp.label}</div>
                <div className="nav">
                  {grp.items.map(([id, label, icon]) => (
                    <button
                      type="button"
                      key={id}
                      className={page === id ? "active" : ""}
                      onClick={() => navigate(id)}
                      aria-current={page === id ? "page" : undefined}
                    >
                      <Icon name={icon} size={17} />
                      <span>{label}</span>
                    </button>
                  ))}
                </div>
              </div>
            ))}
          </nav>

          <div className="side-foot">
            <div className="side-user-card">
              <div className="spread" style={{ marginBottom: 4 }}>
                <span className="side-user-name">{user.username}</span>
                {user.is_super_admin ? (
                  <span className="pill warn">SuperAdmin</span>
                ) : (
                  <span className="pill info">{cap(user.plan || "free")}</span>
                )}
              </div>
              <div className="side-user-org">{user.organization || "Personal workspace"}</div>

              {subSummary && !user.is_super_admin && (
                <div className="side-credits-box">
                  <div className="spread" style={{ fontSize: 11.5, marginBottom: 4 }}>
                    <span className="muted">Monthly Credits</span>
                    <b className="tabular" style={{ color: (subSummary.credits_remaining ?? 0) > 0 ? "var(--ok)" : "var(--critical)" }}>
                      {subSummary.credits_limit >= 999999 ? "Unlimited" : `${subSummary.credits_remaining ?? 0} / ${subSummary.credits_limit ?? 100}`}
                    </b>
                  </div>
                  {subSummary.credits_limit < 999999 && (
                    <div className="cia-track">
                      <i
                        style={{
                          width: `${Math.max(4, Math.min(100, Math.round(((subSummary.credits_remaining ?? 0) / Math.max(1, subSummary.credits_limit || 100)) * 100)))}%`,
                          background: (subSummary.credits_remaining ?? 0) > 15 ? "var(--accent2)" : "var(--critical)",
                        }}
                      />
                    </div>
                  )}
                </div>
              )}

              {!user.is_super_admin && (
                <button
                  type="button"
                  className="btn small block"
                  style={{ marginTop: 10 }}
                  onClick={() => { setDrawerOpen(false); setShowUpgradeModal(true); }}
                >
                  <Icon name="pricing" size={14} /> Plans &amp; Subscription
                </button>
              )}
            </div>

            {!pwaState.standalone && (
              <button
                type="button"
                className="btn small block"
                style={{ marginBottom: 8 }}
                onClick={() => { setDrawerOpen(false); setShowInstallModal(true); }}
              >
                <Icon name="install-app" size={14} /> {pwaState.canNativePrompt ? "Install App (1-Click)" : "Get Desktop & Mobile App"}
              </button>
            )}

            <button type="button" className="btn small ghost block" onClick={logout}>
              <Icon name="logout" size={14} /> Sign out
            </button>
          </div>
        </aside>

        <main className="main">
          <div className="main-inner">
            <div className="workspace-bar">
              <div className="workspace-crumb">
                <span className="status-dot-live" />
                <span className="mono">ORION SOC</span>
                <span className="faint">/</span>
                <span>{NAV_GROUPS.flatMap((g) => g.items).find((i) => i[0] === page)?.[1] || "Workspace"}</span>
              </div>
              <div className="workspace-actions">
                {!pwaState.standalone && (
                  <button
                    type="button"
                    className="icon-btn notif-trigger"
                    onClick={() => setShowInstallModal(true)}
                    aria-label="Install Orion App"
                    title="Install as Desktop or Mobile App"
                    style={pwaState.canNativePrompt ? { borderColor: "var(--accent2)", color: "var(--accent2)" } : undefined}
                  >
                    <Icon name="install-app" size={16} />
                  </button>
                )}
                <button
                  type="button"
                  className="icon-btn notif-trigger"
                  onClick={ctx.toggleTheme}
                  aria-label={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
                  title={theme === "dark" ? "Light mode" : "Dark mode"}
                >
                  <Icon name={theme === "dark" ? "sun" : "moon"} size={16} />
                </button>
                <NotificationBell
                  onSelectAlert={(a) =>
                    setAlertModal({
                      root: viewAlerts(),
                      initial: [a.type === "finding" ? viewFinding(a.finding_id) : viewScan(a.scan_id)],
                    })
                  }
                  onViewAll={() => setAlertModal({ root: viewAlerts(), initial: [] })}
                />
              </div>
            </div>
            <Page key={page} focusScan={focusScan} clearFocus={() => setFocusScan(null)} />
          </div>
        </main>
        {alertModal && (
          <Navigator
            root={alertModal.root}
            initial={alertModal.initial}
            onClose={() => setAlertModal(null)}
          />
        )}
      </div>

      {newScan && (
        <NewScan
          onClose={() => setNewScan(false)}
          onStarted={(id) => {
            setNewScan(false);
            ctx.refresh();
            ctx.openScan(id);
          }}
        />
      )}
      {showUpgradeModal && (
        <UpgradeModal currentPlanId={user.plan} onClose={() => setShowUpgradeModal(false)} />
      )}
      {showInstallModal && (
        <InstallAppModal onClose={() => setShowInstallModal(false)} />
      )}
      <AIAssistantWidget currentScanId={activeScanId} screenContext={screenContext} activePage={page} />
    </AppCtx.Provider>
  );
}
