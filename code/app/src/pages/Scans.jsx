import { useEffect, useState } from "react";
import { useApp } from "../context.jsx";
import { Icon } from "../icons.jsx";
import { PageHeader } from "../ui.jsx";
import ScanProgressView from "../components/ScanProgressView.jsx";
import { ScansList } from "./shared.jsx";

export default function Scans({ focusScan, clearFocus }) {
  const { user, can, openNewScan, setActiveScanId, openReport } = useApp();
  const [selectedScanId, setSelectedScanId] = useState(() => {
    if (focusScan) return focusScan;
    const match = window.location.hash.match(/#\/scans\/([a-zA-Z0-9_-]+)/);
    return match?.[1] || null;
  });

  useEffect(() => {
    if (focusScan) {
      setSelectedScanId(focusScan);
      clearFocus();
    }
  }, [focusScan, clearFocus]);

  useEffect(() => {
    setActiveScanId(selectedScanId);
    return () => setActiveScanId(null);
  }, [selectedScanId, setActiveScanId]);

  const handleOpenScan = (id) => {
    setSelectedScanId(id);
    window.location.hash = `#/scans/${id}`;
  };

  const handleBackToScans = () => {
    setSelectedScanId(null);
    window.location.hash = "#/scans";
  };

  if (selectedScanId) {
    return (
      <div className="full-page-view">
        <div className="back-bar">
          <button type="button" className="btn ghost small" onClick={handleBackToScans}>
            <Icon name="back" size={16} /> Back to Scans List
          </button>
          <span className="pill info">Live Scan Progress &amp; ETA</span>
        </div>
        <ScanProgressView
          id={selectedScanId}
          userEmail={user?.email || ""}
          onOpenReport={(sid) => openReport(sid)}
          onBack={handleBackToScans}
        />
      </div>
    );
  }

  return (
    <>
      <PageHeader title="Scans & AI Pipeline" sub="Track active scan progress, ETA estimates, and email completion notifications">
        {can("scans:run") && (
          <button type="button" className="btn primary hide-mobile" onClick={openNewScan}>
            <Icon name="plus" size={16} /> New scan
          </button>
        )}
      </PageHeader>
      <div className="panel">
        <ScansList onOpen={handleOpenScan} />
      </div>
    </>
  );
}
