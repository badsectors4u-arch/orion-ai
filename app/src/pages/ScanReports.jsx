import { useEffect, useMemo, useState } from "react";
import { api, saveFile, viewReport } from "../api.js";
import { ScoreRing, SeverityStackedBar } from "../charts.jsx";
import { useApp } from "../context.jsx";
import { Icon } from "../icons.jsx";
import { Empty, ErrorBox, PageHeader, SevCounts, Spinner, StatusPill } from "../ui.jsx";
import { DeleteScanButton, FindingDetail, ScanDetail } from "./shared.jsx";
import { ago, cap, errMsg, fmtDate } from "../util.js";

const DONE = ["success", "failed", "cancelled"];

export default function ScanReports({ focusScan, clearFocus }) {
  const { tick, setActiveScanId, can, refresh } = useApp();
  const [scans, setScans] = useState(null);
  const [err, setErr] = useState("");
  const [search, setSearch] = useState("");
  const [selectedScanId, setSelectedScanId] = useState(() => {
    if (focusScan) return focusScan;
    const match = window.location.hash.match(/#\/findings\/([a-zA-Z0-9_-]+)/);
    return match?.[1] || null;
  });
  const [selectedFindingId, setSelectedFindingId] = useState(null);
  const [downloadingPdf, setDownloadingPdf] = useState(null);

  useEffect(() => {
    if (focusScan) {
      setSelectedScanId(focusScan);
      setSelectedFindingId(null);
      clearFocus?.();
    }
  }, [focusScan, clearFocus]);

  useEffect(() => {
    setActiveScanId(selectedScanId);
    return () => setActiveScanId(null);
  }, [selectedScanId, setActiveScanId]);

  const handleSelectReport = (id) => {
    setSelectedScanId(id);
    setSelectedFindingId(null);
    window.location.hash = `#/findings/${id}`;
  };

  const handleBackToReports = () => {
    setSelectedScanId(null);
    setSelectedFindingId(null);
    window.location.hash = "#/findings";
  };

  useEffect(() => {
    api.get("/scans?limit=200")
      .then((res) => {
        const completed = (res.items || []).filter((s) => DONE.includes(s.status));
        setScans(completed);
        setErr("");
      })
      .catch((e) => setErr(errMsg(e)));
  }, [tick]);

  const handleDownloadPdf = async (e, scanId, target) => {
    e.stopPropagation();
    setDownloadingPdf(scanId);
    setErr("");
    try {
      await saveFile(`/scans/${scanId}/pdf`, `Orion-Executive-Report-${(target || "target").replace(/[^a-zA-Z0-9]/g, "_")}.pdf`);
    } catch (e2) {
      setErr("Failed to generate PDF report: " + errMsg(e2));
    } finally {
      setDownloadingPdf(null);
    }
  };

  const handleViewHtml = (e, scanId) => {
    e.stopPropagation();
    setErr("");
    viewReport(scanId).catch((e2) => setErr(errMsg(e2)));
  };

  const filteredScans = useMemo(() => {
    if (!scans) return [];
    const q = search.toLowerCase().trim();
    if (!q) return scans;
    return scans.filter((s) =>
      (s.target || "").toLowerCase().includes(q) || (s.name || "").toLowerCase().includes(q)
    );
  }, [scans, search]);

  const portfolio = useMemo(() => {
    const list = scans || [];
    const scored = list.filter((s) => s.score !== null && s.score !== undefined);
    const avgScore = scored.length
      ? Math.round(scored.reduce((acc, s) => acc + s.score, 0) / scored.length)
      : 100;
    const critTotal = list.reduce((acc, s) => acc + (s.finding_counts?.critical || 0), 0);
    const highTotal = list.reduce((acc, s) => acc + (s.finding_counts?.high || 0), 0);
    return { total: list.length, avgScore, critTotal, highTotal };
  }, [scans]);

  if (selectedFindingId) {
    return (
      <div className="full-page-view">
        <div className="back-bar">
          <button type="button" className="btn ghost small" onClick={() => setSelectedFindingId(null)}>
            <Icon name="back" size={16} /> Back to Scan Report
          </button>
          <span className="pill info">Vulnerability Dossier</span>
        </div>
        <ErrorBox error={err} />
        <FindingDetail id={selectedFindingId} />
      </div>
    );
  }

  if (selectedScanId) {
    return (
      <div className="full-page-view">
        <div className="back-bar">
          <button type="button" className="btn ghost small" onClick={handleBackToReports}>
            <Icon name="back" size={16} /> Back to Reports Library
          </button>
          <span className="pill info">Executive Assessment Dossier</span>
        </div>
        <ErrorBox error={err} />
        <div className="panel">
          <ScanDetail
            id={selectedScanId}
            onOpenFinding={(fid) => setSelectedFindingId(fid)}
            onDeleted={(deletedId) => {
              setScans((prev) => (prev ? prev.filter((x) => x.id !== deletedId) : prev));
              handleBackToReports();
            }}
          />
        </div>
      </div>
    );
  }

  return (
    <>
      <PageHeader
        title="Scan Reports & Dossiers"
        sub="Executive vulnerability dossiers, interactive kill-chain graphs, and recon surface telemetry for completed assessments"
      />

      <ErrorBox error={err} />

      {scans && scans.length > 0 && (
        <div className="grid-4" style={{ marginBottom: 16 }}>
          <div className="stat static">
            <div className="label"><span>Completed Dossiers</span><Icon name="reports" size={16} /></div>
            <div className="value">{portfolio.total}</div>
          </div>
          <div className="stat static">
            <div className="label"><span>Average Posture</span><Icon name="shield" size={16} /></div>
            <div className="value" style={{ color: portfolio.avgScore >= 80 ? "var(--ok)" : portfolio.avgScore >= 50 ? "var(--medium)" : "var(--critical)" }}>
              {portfolio.avgScore}<small> / 100</small>
            </div>
          </div>
          <div className="stat static">
            <div className="label"><span>Critical Findings</span><Icon name="alert" size={16} /></div>
            <div className="value" style={{ color: portfolio.critTotal > 0 ? "var(--critical)" : "var(--ok)" }}>{portfolio.critTotal}</div>
          </div>
          <div className="stat static">
            <div className="label"><span>High Severity</span><Icon name="pulse" size={16} /></div>
            <div className="value" style={{ color: portfolio.highTotal > 0 ? "var(--high)" : "var(--ok)" }}>{portfolio.highTotal}</div>
          </div>
        </div>
      )}

      <div className="row" style={{ marginBottom: 16 }}>
        <div className="search-wrap" style={{ maxWidth: 440 }}>
          <span className="search-icon"><Icon name="search" size={16} /></span>
          <input
            type="text"
            className="input"
            placeholder="Filter reports by target URL, host, or label"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            aria-label="Filter reports"
          />
        </div>
        <span className="muted tabular" style={{ fontSize: 13 }}>
          {filteredScans.length} completed report{filteredScans.length === 1 ? "" : "s"}
        </span>
      </div>

      {!scans ? (
        <Spinner />
      ) : filteredScans.length === 0 ? (
        <div className="panel">
          <Empty title="No completed scan reports">
            Run a security scan from Scans &amp; AI Pipeline. Completed dossiers and PDF exports appear here automatically.
          </Empty>
        </div>
      ) : (
        <div className="stack-md">
          {filteredScans.map((s) => {
            const counts = s.finding_counts || {};
            const risk = s.risk_score !== undefined && s.risk_score !== null
              ? s.risk_score
              : (s.score !== undefined && s.score !== null ? 100 - s.score : null);
            const riskTone = risk > 70 ? "var(--critical)" : risk > 35 ? "var(--high)" : "var(--ok)";

            return (
              <div key={s.id} className="report-card">
                <div style={{ flex: 1, minWidth: 240 }}>
                  <div className="row" style={{ gap: 8, marginBottom: 4 }}>
                    <button type="button" className="report-title-btn" onClick={() => handleSelectReport(s.id)}>
                      {s.name || s.target}
                    </button>
                    <StatusPill status={s.status} />
                  </div>
                  <div className="muted mono" style={{ marginBottom: 6 }}>
                    {cap(s.kind)} · {s.target}
                  </div>
                  <div className="faint tabular" style={{ fontSize: 12 }}>
                    Finished {fmtDate(s.finished_at || s.created_at)} ({ago(s.finished_at || s.created_at)})
                  </div>
                </div>

                <div className="row" style={{ gap: 20 }}>
                  <div style={{ minWidth: 160 }} className="stack-sm">
                    <SeverityStackedBar counts={counts} />
                    <SevCounts counts={counts} />
                  </div>
                  {risk !== null && (
                    <ScoreRing value={risk} size={56} label="RISK" tone={riskTone} strokeWidth={4.5} />
                  )}
                </div>

                <div className="row">
                  <button type="button" className="btn primary small" onClick={() => handleSelectReport(s.id)}>
                    <Icon name="eye" size={14} /> Open Report
                  </button>
                  <button
                    type="button"
                    className="btn small"
                    disabled={downloadingPdf === s.id}
                    onClick={(e) => handleDownloadPdf(e, s.id, s.target)}
                  >
                    {downloadingPdf === s.id ? <Spinner inline /> : <Icon name="download" size={14} />}
                    PDF
                  </button>
                  <button type="button" className="btn small ghost" onClick={(e) => handleViewHtml(e, s.id)}>
                    HTML
                  </button>
                  {can("scans:run") && (
                    <DeleteScanButton
                      scanId={s.id}
                      compact
                      label="Delete"
                      onError={setErr}
                      onDeleted={(deletedId) => {
                        setScans((prev) => (prev ? prev.filter((x) => x.id !== deletedId) : prev));
                        refresh();
                      }}
                    />
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </>
  );
}
