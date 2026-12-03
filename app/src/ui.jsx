import { cloneElement, isValidElement, useEffect, useId } from "react";
import { Icon } from "./icons.jsx";
import { SEVS, cap, statusLabel } from "./util.js";

export function Spinner({ inline = false, label = "Loading" }) {
  return <span className={"spinner" + (inline ? " inline" : "")} role="status" aria-label={label} />;
}

export function Empty({ title, body, children }) {
  return <div className="empty"><b>{title}</b>{children || body}</div>;
}

export function ErrorBox({ error }) {
  return error ? <div className="err" role="alert">{typeof error === "string" ? error : error.message}</div> : null;
}

export function SuccessBox({ message }) {
  return message ? <div className="ok-box" role="status">{message}</div> : null;
}

export function StatusPill({ status }) { return <span className={"pill " + status}>{statusLabel(status)}</span>; }
export function SevPill({ severity }) { return <span className={"pill sev-" + severity}>{cap(severity)}</span>; }

export function Progress({ value, status }) {
  const tone = status === "failed" ? "bad" : status === "success" ? "ok" : "";
  return <div className={"bar " + tone}><i style={{ width: `${Math.max(0, Math.min(100, value || 0))}%` }} /></div>;
}

export function SevCounts({ counts, only }) {
  const list = (only || SEVS.slice(0, 4)).filter((s) => (counts?.[s] || 0) > 0);
  if (!list.length) return <span className="faint">None</span>;
  return <span className="sevcount">{list.map((s) => <span key={s} style={{ color: `var(--${s})` }}>{counts[s]} {s}</span>)}</span>;
}

export function Field({ label, hint, children }) {
  const auto = useId();
  const id = (isValidElement(children) && children.props.id) || auto;
  const control = isValidElement(children) ? cloneElement(children, { id }) : children;
  return <div className="field"><label htmlFor={id}>{label}</label>{control}{hint && <span className="hint">{hint}</span>}</div>;
}

export function Panel({ title, sub, onTitle, actions, children, className = "" }) {
  return (
    <section className={"panel " + className}>
      <div className="panel-head">
        <div>
          {onTitle
            ? <button className="panel-title" onClick={onTitle}>{title}<Icon name="chevron" size={14} /></button>
            : <span className="panel-title" style={{ cursor: "default" }}>{title}</span>}
          {sub && <div className="panel-sub">{sub}</div>}
        </div>
        {actions}
      </div>
      {children}
    </section>
  );
}

/** The "floating window": back button (when there is somewhere to go back to) and X to close. */
export function Floating({ title, onClose, onBack, children, size = "", actions, highZ = false }) {
  useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div className={"overlay" + (highZ ? " overlay-confirm" : "")} onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className={"window " + size} role="dialog" aria-modal="true" aria-label={title}>
        <div className="window-head">
          {onBack && <button type="button" className="icon-btn" onClick={onBack} aria-label="Back"><Icon name="back" size={16} /></button>}
          <h2>{title}</h2>
          {actions}
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close"><Icon name="x" size={16} /></button>
        </div>
        <div className="window-body">{children}</div>
      </div>
    </div>
  );
}

export function ConfirmDialog({ open, title, message, confirmLabel = "Confirm", cancelLabel = "Cancel", tone = "danger", busy = false, error = "", onConfirm, onCancel }) {
  if (!open) return null;
  return (
    <Floating title={title} size="narrow" highZ onClose={busy ? () => {} : onCancel}>
      <ErrorBox error={error} />
      <p className="body-secondary" style={{ marginTop: 0, marginBottom: 20 }}>{message}</p>
      <div className="row" style={{ justifyContent: "flex-end" }}>
        <button type="button" className="btn ghost" onClick={onCancel} disabled={busy}>{cancelLabel}</button>
        <button type="button" className={"btn " + (tone === "danger" ? "danger" : "primary")} onClick={onConfirm} disabled={busy}>
          {busy && <Spinner inline />}{confirmLabel}
        </button>
      </div>
    </Floating>
  );
}

export function PageHeader({ title, sub, children }) {
  return (
    <header className="topbar">
      <div><h1>{title}</h1>{sub && <p>{sub}</p>}</div>
      {children && <div className="row">{children}</div>}
    </header>
  );
}
