import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../api.js";
import { Icon } from "../icons.jsx";
import { SevPill, Spinner } from "../ui.jsx";
import { ago } from "../util.js";

const ACK_KEY = "orion_alerts_ack_v1";

/**
 * Persistent header notification bell + frosted popover listing live high/critical
 * vulnerability alerts and failed scan events.
 */
export default function NotificationBell({ onSelectAlert, onViewAll }) {
  const [open, setOpen] = useState(false);
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(false);
  const [ackIds, setAckIds] = useState(() => {
    try {
      const raw = localStorage.getItem(ACK_KEY);
      return raw ? JSON.parse(raw) : [];
    } catch {
      return [];
    }
  });
  const wrapRef = useRef(null);

  const fetchAlerts = useCallback(async () => {
    setLoading(true);
    try {
      const items = await api.get("/alerts?limit=20");
      setAlerts(Array.isArray(items) ? items : []);
    } catch {
      // Keep existing state silently on transient background poll failure
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchAlerts();
    const timer = setInterval(fetchAlerts, 20000);
    return () => clearInterval(timer);
  }, [fetchAlerts]);

  useEffect(() => {
    if (!open) return;
    fetchAlerts();
    const onDocClick = (e) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target)) setOpen(false);
    };
    const onKey = (e) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDocClick);
    window.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      window.removeEventListener("keydown", onKey);
    };
  }, [open, fetchAlerts]);

  const unreadCount = alerts.filter((a) => !ackIds.includes(a.id)).length;

  function markAllRead() {
    const next = Array.from(new Set([...ackIds, ...alerts.map((a) => a.id)])).slice(-200);
    setAckIds(next);
    try {
      localStorage.setItem(ACK_KEY, JSON.stringify(next));
    } catch {
      // Ignore storage quota errors
    }
  }

  function handleSelect(a) {
    if (!ackIds.includes(a.id)) {
      const next = [...ackIds, a.id].slice(-200);
      setAckIds(next);
      try {
        localStorage.setItem(ACK_KEY, JSON.stringify(next));
      } catch {
        // Ignore storage quota errors
      }
    }
    setOpen(false);
    onSelectAlert?.(a);
  }

  return (
    <div className="notif-wrap" ref={wrapRef}>
      <button
        type="button"
        className={"icon-btn notif-trigger" + (open ? " active" : "")}
        onClick={() => setOpen((v) => !v)}
        aria-label="Security Notifications"
        aria-expanded={open}
        data-testid="notification-bell"
      >
        <Icon name="bell" size={18} />
        {unreadCount > 0 && (
          <span className="notif-badge" data-testid="notification-badge">
            {unreadCount > 99 ? "99+" : unreadCount}
          </span>
        )}
      </button>

      {open && (
        <div className="notif-popover" role="dialog" aria-label="Security Alerts" data-testid="notification-popover">
          <div className="notif-head">
            <div>
              <strong>Security Alerts</strong>
              <span className="notif-sub">
                {alerts.length ? `${unreadCount} unread of ${alerts.length} recent events` : "No active critical alerts"}
              </span>
            </div>
            {unreadCount > 0 && (
              <button type="button" className="link" style={{ fontSize: 12 }} onClick={markAllRead}>
                Mark read
              </button>
            )}
          </div>

          <div className="notif-body">
            {loading && !alerts.length ? (
              <div style={{ padding: 20 }}>
                <Spinner />
              </div>
            ) : alerts.length === 0 ? (
              <div className="notif-empty">
                <Icon name="check-circle" size={20} style={{ color: "var(--ok)" }} />
                <span>All clear. No open critical or high findings right now.</span>
              </div>
            ) : (
              alerts.map((a) => {
                const isUnread = !ackIds.includes(a.id);
                return (
                  <button
                    key={a.id}
                    type="button"
                    className={"notif-item" + (isUnread ? " unread" : "")}
                    onClick={() => handleSelect(a)}
                  >
                    <div className="row" style={{ justifyContent: "space-between", alignItems: "center", width: "100%" }}>
                      <SevPill severity={a.severity} />
                      <span className="faint mono" style={{ fontSize: 11 }}>{ago(a.time)}</span>
                    </div>
                    <b className="notif-item-title">{a.title}</b>
                    <span className="mono notif-item-asset">{a.asset}</span>
                  </button>
                );
              })
            )}
          </div>

          <div className="notif-foot">
            <button
              type="button"
              className="btn ghost small block"
              onClick={() => {
                setOpen(false);
                onViewAll?.();
              }}
            >
              View full alert feed
              <Icon name="arrow-right" size={14} />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
