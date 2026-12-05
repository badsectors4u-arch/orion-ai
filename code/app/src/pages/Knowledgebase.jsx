import { useCallback, useEffect, useState } from "react";
import { api } from "../api.js";
import { Icon } from "../icons.jsx";
import { Empty, ErrorBox, PageHeader, SevPill, Spinner } from "../ui.jsx";
import { SEVS, cap, errMsg } from "../util.js";
import { CopyButton } from "./shared.jsx";

export function Knowledgebase() {
  const [articles, setArticles] = useState(null);
  const [err, setErr] = useState("");
  const [search, setSearch] = useState("");
  const [sev, setSev] = useState("");
  const [expanded, setExpanded] = useState(null);
  const [details, setDetails] = useState({});
  const [detailLoading, setDetailLoading] = useState({});
  const [detailErr, setDetailErr] = useState({});
  const [nvdQuery, setNvdQuery] = useState("");
  const [nvdBusy, setNvdBusy] = useState(false);
  const [nvdErr, setNvdErr] = useState("");
  const [nvdItems, setNvdItems] = useState(null);

  const runNvdLookup = async (e) => {
    e && e.preventDefault();
    const q = nvdQuery.trim();
    if (!q) return;
    setNvdBusy(true);
    setNvdErr("");
    try {
      const isCve = /^CVE-\d{4}-\d{4,7}$/i.test(q);
      const param = isCve ? `cve_id=${encodeURIComponent(q.toUpperCase())}` : `q=${encodeURIComponent(q)}`;
      const res = await api.get(`/findings/nvd/lookup?${param}`);
      setNvdItems(res.items || []);
    } catch (err2) {
      setNvdErr(errMsg(err2));
      setNvdItems([]);
    } finally {
      setNvdBusy(false);
    }
  };

  const load = useCallback(() => {
    const p = new URLSearchParams();
    if (sev) p.set("severity", sev);
    if (search.trim()) p.set("search", search.trim());
    const qs = p.toString();
    api.get("/knowledgebase" + (qs ? "?" + qs : ""))
      .then((d) => { setArticles(Array.isArray(d) ? d : []); setErr(""); })
      .catch((e) => { setErr(errMsg(e)); setArticles([]); });
  }, [sev, search]);

  useEffect(() => {
    const t = setTimeout(load, 200);
    return () => clearTimeout(t);
  }, [load]);

  const fetchDetail = (id) => {
    setDetailLoading((m) => ({ ...m, [id]: true }));
    setDetailErr((m) => ({ ...m, [id]: "" }));
    api.get("/knowledgebase/" + encodeURIComponent(id))
      .then((d) => {
        setDetails((m) => ({ ...m, [id]: d }));
      })
      .catch((e) => {
        setDetailErr((m) => ({ ...m, [id]: errMsg(e) }));
      })
      .finally(() => {
        setDetailLoading((m) => ({ ...m, [id]: false }));
      });
  };

  const toggle = (art) => {
    const next = expanded === art.id ? null : art.id;
    setExpanded(next);
    if (next && !details[art.id] && !detailLoading[art.id]) {
      fetchDetail(art.id);
    }
  };

  return (
    <div className="stack-md">
      <PageHeader
        title="OWASP Security Knowledgebase"
        sub="Developer reference for vulnerability classes, insecure patterns, and hardened code fixes."
      />

      <div className="panel subtle">
        <div className="spread" style={{ marginBottom: 10, flexWrap: "wrap", gap: 8 }}>
          <div>
            <b className="row" style={{ gap: 6, fontSize: 14 }}>
              <Icon name="shield" size={15} style={{ color: "var(--accent2)" }} />
              Live NIST NVD, CISA KEV &amp; EPSS Vulnerability Lookup
            </b>
            <div className="muted" style={{ fontSize: 12 }}>
              Query real-time CVSS scores, CVSS vectors, active exploitation status, and vendor patch links from NVD v2.0.
            </div>
          </div>
          <span className="pill info">NVD v2.0 · CISA KEV · EPSS</span>
        </div>
        <form onSubmit={runNvdLookup} className="row" style={{ gap: 8 }}>
          <input
            className="input"
            style={{ flex: 1 }}
            value={nvdQuery}
            onChange={(e) => setNvdQuery(e.target.value)}
            placeholder="Enter CVE ID (e.g. CVE-2023-34362) or technology (e.g. Apache 2.4.49)"
            aria-label="Search NIST NVD CVE database"
          />
          <button type="submit" className="btn primary" disabled={nvdBusy || !nvdQuery.trim()}>
            {nvdBusy ? <Spinner inline /> : <Icon name="search" size={14} />}
            Lookup NVD
          </button>
          {nvdItems !== null && (
            <button type="button" className="btn ghost" onClick={() => { setNvdItems(null); setNvdErr(""); setNvdQuery(""); }}>
              Clear
            </button>
          )}
        </form>
        <ErrorBox error={nvdErr} />
        {Array.isArray(nvdItems) && (
          nvdItems.length === 0 ? (
            <div className="muted" style={{ fontSize: 12.5, marginTop: 10 }}>No matching CVE records returned from NIST NVD.</div>
          ) : (
            <div className="stack-sm" style={{ marginTop: 12 }}>
              {nvdItems.map((item) => (
                <div key={item.cve_id} className="panel well">
                  <div className="spread" style={{ marginBottom: 6, flexWrap: "wrap", gap: 6 }}>
                    <div className="row" style={{ gap: 8 }}>
                      <b className="mono" style={{ color: "var(--accent2)" }}>{item.cve_id}</b>
                      <SevPill severity={item.severity || "medium"} />
                      {item.cvss_score != null && (
                        <span className="pill warn mono">CVSS {Number(item.cvss_score).toFixed(1)}</span>
                      )}
                      {item.kev_listed && (
                        <span className="pill critical">CISA KEV Exploited</span>
                      )}
                      {item.epss_score != null && (
                        <span className="pill info mono">EPSS {item.epss_score}%</span>
                      )}
                    </div>
                    {item.nvd_url && (
                      <a href={item.nvd_url} target="_blank" rel="noreferrer" className="btn small ghost">
                        <Icon name="external" size={12} /> NVD Advisory
                      </a>
                    )}
                  </div>
                  {item.cvss_vector && (
                    <div className="mono faint" style={{ fontSize: 11.5, marginBottom: 4 }}>{item.cvss_vector}</div>
                  )}
                  <p className="body-secondary" style={{ margin: 0, fontSize: 12.5 }}>{item.description}</p>
                </div>
              ))}
            </div>
          )
        )}
      </div>

      <div className="panel">
        <div className="row" style={{ gap: 12, marginBottom: 14 }}>
          <div className="search-wrap">
            <span className="search-icon"><Icon name="search" size={15} /></span>
            <input
              type="search"
              className="input"
              placeholder="Search by vulnerability, CWE ID, or remediation guidance..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              aria-label="Search knowledgebase articles"
            />
          </div>
          {search && (
            <button type="button" className="btn ghost small" onClick={() => setSearch("")}>
              Clear
            </button>
          )}
        </div>

        <div className="chips" role="group" aria-label="Filter by severity">
          <button
            type="button"
            className={"chip" + (sev === "" ? " active" : "")}
            onClick={() => setSev("")}
          >
            All
          </button>
          {SEVS.map((s) => (
            <button
              key={s}
              type="button"
              className={"chip" + (sev === s ? " active" : "")}
              onClick={() => setSev(s)}
            >
              {cap(s)}
            </button>
          ))}
        </div>
      </div>

      <ErrorBox error={err} />

      {!articles ? (
        <Spinner />
      ) : articles.length === 0 ? (
        <div className="panel">
          <Empty title="No matching guidance" body="Adjust the search query or severity filter to explore more articles." />
        </div>
      ) : (
        <div className="stack-md">
          {articles.map((art) => {
            const isOpen = expanded === art.id;
            const detail = details[art.id] || art;
            const isLoading = !!detailLoading[art.id];
            const artErr = detailErr[art.id] || "";
            const refs = Array.isArray(detail.references) ? detail.references : [];

            return (
              <article key={art.id} className="panel">
                <button
                  type="button"
                  onClick={() => toggle(art)}
                  aria-expanded={isOpen}
                  aria-controls={`kb-panel-${art.id}`}
                  style={{
                    width: "100%",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 12,
                    background: "none",
                    border: 0,
                    padding: 0,
                    color: "inherit",
                    textAlign: "left",
                    cursor: "pointer",
                  }}
                >
                  <div className="row" style={{ gap: 10 }}>
                    <SevPill severity={art.severity || "info"} />
                    {art.cwe_id && <span className="pill">{art.cwe_id}</span>}
                    <span style={{ fontWeight: 600, fontSize: 15, color: "var(--text)" }}>
                      {art.title}
                    </span>
                  </div>
                  <Icon name={isOpen ? "chevron-up" : "chevron-down"} size={16} className="muted" />
                </button>

                {isOpen && (
                  <div
                    id={`kb-panel-${art.id}`}
                    className="stack-md"
                    style={{ marginTop: 16, paddingTop: 16, borderTop: "1px solid var(--border)" }}
                  >
                    <p className="body-secondary" style={{ margin: 0 }}>
                      {detail.description}
                    </p>

                    {artErr && (
                      <div className="stack-sm">
                        <ErrorBox error={artErr} />
                        <div>
                          <button type="button" className="btn small" onClick={() => fetchDetail(art.id)}>
                            <Icon name="refresh" size={13} /> Retry code examples
                          </button>
                        </div>
                      </div>
                    )}

                    {isLoading ? (
                      <div className="row" style={{ gap: 8 }}>
                        <Spinner inline />
                        <span className="muted">Loading code comparison...</span>
                      </div>
                    ) : (
                      (detail.vulnerable_code || detail.remediation_code !== undefined) && (
                        <div className="code-diff-grid">
                          {detail.vulnerable_code && (
                            <div className="code-diff-panel">
                              <div className="spread">
                                <span className="row" style={{ fontSize: 12.5, fontWeight: 600, color: "var(--critical)" }}>
                                  <Icon name="x-circle" size={14} /> Vulnerable Pattern
                                </span>
                                <CopyButton text={detail.vulnerable_code} label="Copy snippet" />
                              </div>
                              <pre className="code-block code-diff-box vuln">{detail.vulnerable_code}</pre>
                            </div>
                          )}

                          <div className="code-diff-panel">
                            {detail.remediation_code ? (
                              <>
                                <div className="spread">
                                  <span className="row" style={{ fontSize: 12.5, fontWeight: 600, color: "var(--ok)" }}>
                                    <Icon name="check-circle" size={14} /> Hardened Implementation
                                  </span>
                                  <CopyButton text={detail.remediation_code} label="Copy fix" />
                                </div>
                                <pre className="code-block code-diff-box safe">{detail.remediation_code}</pre>
                              </>
                            ) : (
                              detail.remediation_code === null && (
                                <div className="note" style={{ marginBottom: 0 }}>
                                  Hardened remediation code templates require an active Starter, Pro, or Enterprise plan.
                                </div>
                              )
                            )}
                          </div>
                        </div>
                      )
                    )}

                    {refs.length > 0 && (
                      <div className="row" style={{ gap: 10 }}>
                        <span className="muted" style={{ fontSize: 12 }}>References:</span>
                        {refs.map((ref, i) => (
                          <a
                            key={i}
                            href={ref}
                            target="_blank"
                            rel="noreferrer noopener"
                            className="link"
                            style={{ display: "inline-flex", alignItems: "center", gap: 4, fontSize: 12 }}
                          >
                            {ref.replace(/^https?:\/\//, "").split("/")[0]} <Icon name="external" size={12} />
                          </a>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}

export default Knowledgebase;
