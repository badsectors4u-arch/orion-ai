let token =
  localStorage.getItem("orion.token") ||
  sessionStorage.getItem("orion.token") ||
  "";
if (token && !localStorage.getItem("orion.token")) {
  try { localStorage.setItem("orion.token", token); } catch { /* ignore */ }
}
let onLost = () => {};

export const session = {
  get token() { return token; },
  set(t) {
    token = t || "";
    try {
      if (t) {
        localStorage.setItem("orion.token", t);
        sessionStorage.removeItem("orion.token");
      } else {
        localStorage.removeItem("orion.token");
        sessionStorage.removeItem("orion.token");
      }
    } catch { /* ignore storage quota errors */ }
  },
  onLost(fn) { onLost = fn; },
};

if (typeof window !== "undefined") {
  window.addEventListener("storage", (e) => {
    if (e.key === "orion.token") {
      token = e.newValue || "";
      if (!token) onLost();
    }
  });
}

function messageFrom(detail, status) {
  if (!detail) return `Request failed (${status}).`;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail.map((d) => String(d.msg || "").replace(/^Value error, /, "")).filter(Boolean).join(" ") || "Invalid input.";
  }
  if (detail.message) return detail.message;
  if (detail.password) return detail.password.join(" ");
  return "Request failed.";
}

export class ApiError extends Error {
  constructor(status, detail) {
    super(messageFrom(detail, status));
    this.status = status;
    this.detail = detail;
  }
}

async function send(method, path, body, tokenOverride) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const t = tokenOverride || token;
  if (t) headers.Authorization = "Bearer " + t;
  let res;
  try {
    res = await fetch("/api" + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch {
    throw new ApiError(0, "Could not reach the Orion server. Is it running?");
  }
  if (res.status === 401 && !tokenOverride && token) onLost();
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = null; }
  if (!res.ok) throw new ApiError(res.status, data && data.detail);
  return data;
}

export const api = {
  get: (p, t) => send("GET", p, undefined, t),
  post: (p, b = {}, t) => send("POST", p, b, t),
  put: (p, b = {}, t) => send("PUT", p, b, t),
  patch: (p, b = {}, t) => send("PATCH", p, b, t),
  del: (p, t) => send("DELETE", p, undefined, t),
  delete: (p, t) => send("DELETE", p, undefined, t),
};

async function blobOf(path) {
  const res = await fetch("/api" + path, { headers: { Authorization: "Bearer " + token } });
  if (!res.ok) {
    let d = null;
    try { d = (await res.json()).detail; } catch { /* ignore */ }
    throw new ApiError(res.status, d);
  }
  return res.blob();
}

export async function viewReport(scanId) {
  const win = window.open("", "_blank");               // open first so pop-up blockers allow it
  try {
    const blob = await blobOf(`/reports/${scanId}/html`);
    const url = URL.createObjectURL(new Blob([await blob.text()], { type: "text/html" }));
    if (win) win.location.href = url;
  } catch (e) {
    if (win) win.close();
    throw e;
  }
}

export async function saveFile(path, filename) {
  const url = URL.createObjectURL(await blobOf(path));
  const a = document.createElement("a");
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
