let deferredPrompt = null;
let installedFlag = false;
const listeners = new Set();

function notify() {
  const snapshot = getPwaState();
  listeners.forEach((cb) => {
    try {
      cb(snapshot);
    } catch {
      // ignore listener errors
    }
  });
}

export function isStandaloneMode() {
  if (typeof window === "undefined") return false;
  return (
    window.matchMedia?.("(display-mode: standalone)").matches === true ||
    window.navigator?.standalone === true
  );
}

export function detectPlatform() {
  if (typeof navigator === "undefined") return { os: "desktop", label: "Desktop", isIOS: false, isAndroid: false };
  const ua = navigator.userAgent || "";
  const isIOS = /iPad|iPhone|iPod/.test(ua) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
  const isAndroid = /Android/i.test(ua);
  const isMac = /Macintosh|Mac OS X/i.test(ua) && !isIOS;
  const isWin = /Windows/i.test(ua);
  const label = isIOS
    ? "iPhone / iPad"
    : isAndroid
    ? "Android"
    : isMac
    ? "macOS"
    : isWin
    ? "Windows"
    : "Desktop";
  return { os: isIOS ? "ios" : isAndroid ? "android" : "desktop", label, isIOS, isAndroid };
}

export function getPwaState() {
  return {
    canNativePrompt: Boolean(deferredPrompt),
    installed: installedFlag || isStandaloneMode(),
    standalone: isStandaloneMode(),
    platform: detectPlatform(),
  };
}

export function subscribePwa(cb) {
  listeners.add(cb);
  cb(getPwaState());
  return () => listeners.delete(cb);
}

export async function triggerNativeInstall() {
  if (!deferredPrompt) return { outcome: "unavailable" };
  const promptEvent = deferredPrompt;
  deferredPrompt = null;
  notify();
  try {
    await promptEvent.prompt();
    const choice = await promptEvent.userChoice;
    if (choice?.outcome === "accepted") {
      installedFlag = true;
    }
    notify();
    return choice || { outcome: "dismissed" };
  } catch {
    notify();
    return { outcome: "dismissed" };
  }
}

export function initPwa() {
  if (typeof window === "undefined") return;
  window.addEventListener("beforeinstallprompt", (e) => {
    e.preventDefault();
    deferredPrompt = e;
    notify();
  });
  window.addEventListener("appinstalled", () => {
    deferredPrompt = null;
    installedFlag = true;
    notify();
  });
  if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
      navigator.serviceWorker.register("./sw.js", { scope: "./" }).catch(() => {});
    });
  }
}
