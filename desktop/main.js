// Orion desktop client: a hardened window around the Orion server's web UI.
// The IT admin installs the Orion server (Docker) and each user opens this app and enters the server address once.
const { app, BrowserWindow, Menu, dialog, ipcMain, session, shell } = require("electron");
const fs = require("fs");
const path = require("path");

const configFile = () => path.join(app.getPath("userData"), "orion-config.json");
function readConfig() {
  try { return JSON.parse(fs.readFileSync(configFile(), "utf8")); } catch { return {}; }
}
function writeConfig(cfg) {
  fs.mkdirSync(path.dirname(configFile()), { recursive: true });
  fs.writeFileSync(configFile(), JSON.stringify(cfg, null, 2), { mode: 0o600 });
}

/** Accepts only http(s) addresses; returns the origin ("https://orion.company.local") or null. */
function normalizeServer(input) {
  try {
    const raw = /^[a-z]+:\/\//i.test(String(input).trim()) ? String(input).trim() : "https://" + String(input).trim();
    const u = new URL(raw);
    if (!["http:", "https:"].includes(u.protocol) || !u.hostname) return null;
    return u.origin;
  } catch { return null; }
}

let win = null;
let serverOrigin = null;

function loadApp() {
  const cfg = readConfig();
  serverOrigin = cfg.server || null;
  if (serverOrigin) win.loadURL(serverOrigin + "/");
  else win.loadFile(path.join(__dirname, "connect.html"));
}

function createWindow() {
  win = new BrowserWindow({
    width: 1440, height: 900, minWidth: 1100, minHeight: 700, backgroundColor: "#060b16",
    title: "Orion", icon: path.join(__dirname, "build", "icon.png"),
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true, nodeIntegration: false, sandbox: true, webSecurity: true,
      devTools: !app.isPackaged,
    },
  });
  // The window may only show the local connect page or the configured Orion server.
  win.webContents.on("will-navigate", (event, url) => {
    const ok = url.startsWith("file://") || (serverOrigin && new URL(url).origin === serverOrigin);
    if (!ok) { event.preventDefault(); }
  });
  // Reports open as blank/blob windows; everything else is refused.
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (url === "" || url === "about:blank" || url.startsWith("blob:")) {
      return { action: "allow", overrideBrowserWindowOptions: { webPreferences: { sandbox: true, contextIsolation: true, nodeIntegration: false } } };
    }
    return { action: "deny" };
  });
  loadApp();
}

// Trust-on-first-use for self-signed server certificates (common on internal networks).
function setupCertificateTrust() {
  app.on("certificate-error", async (event, webContents, url, error, certificate, callback) => {
    event.preventDefault();
    if (!serverOrigin || new URL(url).origin !== serverOrigin) return callback(false);
    const cfg = readConfig();
    if (cfg.pinnedCert && cfg.pinnedCert === certificate.fingerprint) return callback(true);
    const { response } = await dialog.showMessageBox(win, {
      type: "warning", buttons: ["Trust this server", "Cancel"], defaultId: 1, cancelId: 1,
      title: "Unverified server certificate",
      message: `Orion cannot verify the certificate of ${serverOrigin}`,
      detail: `Reason: ${error}\nFingerprint: ${certificate.fingerprint}\n\nOnly continue if your IT administrator gave you this fingerprint.`,
    });
    if (response === 0) { writeConfig({ ...cfg, pinnedCert: certificate.fingerprint }); return callback(true); }
    callback(false);
  });
}

function setupMenu() {
  const template = [
    { label: "Orion", submenu: [
      { label: "Change server...", click: () => { const cfg = readConfig(); delete cfg.server; delete cfg.pinnedCert; writeConfig(cfg); loadApp(); } },
      { label: "Reload", accelerator: "CmdOrCtrl+R", click: () => win && win.reload() },
      { type: "separator" }, { role: "quit" } ] },
    { label: "View", submenu: [{ role: "resetZoom" }, { role: "zoomIn" }, { role: "zoomOut" }, { role: "togglefullscreen" }] },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

ipcMain.handle("orion:save-server", (event, input) => {
  if (!win || event.sender !== win.webContents) return { ok: false, error: "Not allowed." };   // only our own window
  const origin = normalizeServer(input);
  if (!origin) return { ok: false, error: "Enter a valid address, e.g. https://orion.company.local" };
  writeConfig({ ...readConfig(), server: origin });
  serverOrigin = origin;
  win.loadURL(origin + "/");
  return { ok: true };
});

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on("second-instance", () => { if (win) { if (win.isMinimized()) win.restore(); win.focus(); } });
  app.whenReady().then(() => {
    session.defaultSession.setPermissionRequestHandler((wc, permission, cb) => cb(false));   // no camera/mic/geo etc.
    setupCertificateTrust();
    setupMenu();
    createWindow();
  });
  app.on("window-all-closed", () => app.quit());
}
