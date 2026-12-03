export const SEVS = ["critical", "high", "medium", "low", "info"];
export const sevColor = (s) => `var(--${s})`;
export const cap = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : "");
export const statusLabel = (s) => ({ awaiting_approval: "Awaiting approval", false_positive: "False positive" }[s] || cap(s));

export function fmtDate(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  return isNaN(d) ? "-" : d.toLocaleString([], { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}
export function ago(iso) {
  if (!iso) return "-";
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}
export const shortDate = (iso) => (iso ? iso.slice(5) : "");
export const errMsg = (e) => (e && e.message) || "Something went wrong.";
export function fmtDuration(sec) {
  if (sec == null || isNaN(sec) || sec < 0) return "-";
  const total = Math.round(sec);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}
