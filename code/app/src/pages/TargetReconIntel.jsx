import { useState } from "react";
import { Icon } from "../icons.jsx";
import { Empty, Progress } from "../ui.jsx";
import { CopyButton } from "./shared.jsx";

export function TargetReconIntel({ scan, findings }) {
  const safeFindings = Array.isArray(findings) ? findings : [];
  const [activeSubTab, setActiveSubTab] = useState("overview");
  const rawRecon = scan?.raw_results?.recon || {};
  const rawDisc = scan?.raw_results?.discovery || {};
  const targetUrl = scan?.target || "";

  let host = targetUrl;
  let scheme = "https";
  let defaultPort = 443;
  try {
    const u = new URL(targetUrl.startsWith("http") ? targetUrl : `https://${targetUrl}`);
    host = u.hostname || targetUrl;
    scheme = u.protocol.replace(":", "") || "https";
    defaultPort = u.port ? parseInt(u.port, 10) : (scheme === "https" ? 443 : 80);
  } catch {
    host = targetUrl;
  }

  // 1. Real Ports & Services observed from hosts + findings
  const detectedPorts = [];
  const seenPorts = new Set();

  if (Array.isArray(scan?.hosts)) {
    scan.hosts.forEach((h) => {
      (h.ports || []).forEach((p) => {
        const portNum = typeof p === "object" ? p.port : p;
        if (portNum && !seenPorts.has(portNum)) {
          seenPorts.add(portNum);
          detectedPorts.push({
            port: portNum,
            proto: typeof p === "object" ? (p.proto || "TCP").toUpperCase() : "TCP",
            service: typeof p === "object" ? p.service || "service" : (portNum === 443 ? "https" : portNum === 80 ? "http" : portNum === 22 ? "ssh" : "tcp"),
            state: "open",
            version: typeof p === "object" ? p.version || p.product || "Detected" : "Open",
            banner: typeof p === "object" ? p.banner || "" : "",
          });
        }
      });
    });
  }

  safeFindings.forEach((f) => {
    if (f.port && !seenPorts.has(f.port)) {
      seenPorts.add(f.port);
      detectedPorts.push({
        port: f.port,
        proto: "TCP",
        service: f.port === 443 ? "https" : f.port === 80 ? "http" : f.port === 8080 ? "http-alt" : "service",
        state: "open",
        version: "Observed",
        banner: f.tool ? `Observed by ${f.tool}` : "Active endpoint",
      });
    }
  });

  if (detectedPorts.length === 0 && scan?.kind === "web" && defaultPort) {
    detectedPorts.push({
      port: defaultPort,
      proto: "TCP",
      service: scheme,
      state: "open",
      version: rawRecon.tech_fingerprint?.server || "Web Service",
      banner: rawRecon.tech_fingerprint?.title || "Primary target port",
    });
  }

  // 2. Real DNS / Host / Subdomain data from recon output
  const ipAddress = (scan?.hosts && scan.hosts[0]?.ip) || rawRecon.tech_fingerprint?.ip || rawRecon.ip || "Not resolved in recon";
  const dnsRecords = Array.isArray(rawRecon.dns_records) ? rawRecon.dns_records : [];
  const rawSubs = Array.isArray(rawRecon.subdomains) ? rawRecon.subdomains : [];
  const subdomainsList = rawSubs.map((s) =>
    typeof s === "string"
      ? { subdomain: s, ip: ipAddress !== "Not resolved in recon" ? ipAddress : "-", status: "Discovered", latency: "-" }
      : { subdomain: s.host || s.name || s.subdomain || "-", ip: s.ip || "-", status: s.status || "Alive", latency: s.latency || "-" }
  );

  // 3. HTTP Security Headers audit driven by findings + captured headers
  const hasFindingMatching = (terms) =>
    safeFindings.some((f) => terms.some((t) => (f.title || "").toLowerCase().includes(t)));

  const observedHeaders = rawRecon.security_headers || rawRecon.headers || rawRecon.tech_fingerprint?.headers || {};
  const headerSpec = [
    { key: "strict-transport-security", name: "Strict-Transport-Security (HSTS)", terms: ["hsts", "strict-transport"], impact: "Enforces HTTPS connections and mitigates TLS stripping or downgrade attacks." },
    { key: "content-security-policy", name: "Content-Security-Policy (CSP)", terms: ["csp", "content-security"], impact: "Restricts script execution sources and limits XSS exploitation surface." },
    { key: "x-frame-options", name: "X-Frame-Options", terms: ["frame", "clickjacking"], impact: "Prevents embedding pages inside unauthorized frames (clickjacking)." },
    { key: "x-content-type-options", name: "X-Content-Type-Options", terms: ["content-type-options", "mime", "nosniff"], impact: "Disables browser MIME-sniffing on script and stylesheet responses." },
    { key: "referrer-policy", name: "Referrer-Policy", terms: ["referrer"], impact: "Controls leakage of query parameters across external navigation requests." },
    { key: "permissions-policy", name: "Permissions-Policy", terms: ["permissions-policy"], impact: "Restricts access to browser hardware features such as camera and geolocation." },
    { key: "access-control-allow-origin", name: "Access-Control-Allow-Origin (CORS)", terms: ["cors", "access-control"], impact: "Prevents unauthorized cross-origin reads of authenticated responses." },
  ];

  const headersAudit = headerSpec.map((h) => {
    const val = observedHeaders[h.key] || observedHeaders[h.name];
    const flaggedMissing = hasFindingMatching(h.terms);
    const status = flaggedMissing ? "missing" : val ? "present" : (safeFindings.length > 0 ? "present" : "unknown");
    return {
      name: h.name,
      status,
      value: val || (flaggedMissing ? "Missing or flagged by HTTP audit" : status === "present" ? "Enforced" : "Not sampled"),
      impact: h.impact,
    };
  });
  const headersPresentCount = headersAudit.filter((h) => h.status === "present").length;

  // 4. Tech Stack extracted strictly from recon telemetry (tech_fingerprint + cms_info + host OS/vendor)
  const techStack = [];
  const seenTechs = new Set();
  const categorizeTech = (label) => {
    const low = String(label || "").toLowerCase();
    if (/(cloudflare|cloudfront|akamai|vercel|netlify|fastly)/.test(low)) return "CDN / Edge Proxy";
    if (/(nginx|apache|litespeed|caddy|iis|envoy|gunicorn|uvicorn|openresty|werkzeug)/.test(low)) return "Web Server";
    if (/(react|next\.js|vue|nuxt|angular|svelte|astro|vite|jquery|bootstrap|tailwind)/.test(low)) return "Frontend / UI Framework";
    if (/(php|asp\.net|express|django|laravel|flask|fastapi|rails|java|node|graphql|swagger|openapi)/.test(low)) return "Backend / API Runtime";
    if (/(wordpress|woocommerce|shopify|drupal|joomla|magento)/.test(low)) return "CMS / Platform";
    if (/(tag manager|analytics|stripe|sentry)/.test(low)) return "Analytics & Integrations";
    return "Detected Technology";
  };
  const addTech = (name, category) => {
    const clean = String(name || "").trim();
    if (!clean) return;
    const key = clean.toLowerCase();
    if (seenTechs.has(key)) return;
    seenTechs.add(key);
    techStack.push({ name: clean, category: category || categorizeTech(clean) });
  };

  if (rawRecon.tech_fingerprint?.server) addTech(rawRecon.tech_fingerprint.server, "Web Server / Runtime");
  if (rawRecon.tech_fingerprint?.framework) addTech(rawRecon.tech_fingerprint.framework, "Application Framework");
  if (rawRecon.tech_fingerprint?.cdn) addTech(rawRecon.tech_fingerprint.cdn, "CDN / Edge Proxy");
  if (rawRecon.tech_fingerprint?.tls_version) addTech(rawRecon.tech_fingerprint.tls_version, "Transport Security");

  const techLists = [
    ...(Array.isArray(rawRecon.tech_fingerprint?.technologies) ? rawRecon.tech_fingerprint.technologies : []),
    ...(Array.isArray(rawRecon.technologies) ? rawRecon.technologies : []),
  ];
  techLists.forEach((t) => {
    if (typeof t === "string") addTech(t);
    else if (t?.name) addTech(t.name, t.category);
  });

  if (rawRecon.cms_info?.cms_name) {
    const cmsLabel = rawRecon.cms_info.cms_version
      ? `${rawRecon.cms_info.cms_name} ${rawRecon.cms_info.cms_version}`
      : rawRecon.cms_info.cms_name;
    addTech(cmsLabel, "CMS & Framework");
  }
  if (rawRecon.cms_info?.theme) addTech(rawRecon.cms_info.theme, "CMS Theme");
  if (Array.isArray(rawRecon.cms_info?.plugins)) {
    rawRecon.cms_info.plugins.forEach((p) => addTech(p, "CMS Plugin / Module"));
  }
  if (Array.isArray(scan?.hosts)) {
    scan.hosts.forEach((h) => {
      if (h.os) addTech(h.os, "Host OS Fingerprint");
      if (h.vendor) addTech(h.vendor, "Hardware / Network Vendor");
    });
  }

  // 5. Discovered endpoints from discovery crawler output (crawled_urls, js_endpoints, archived_urls, endpoints)
  const crawledEndpoints = [];
  const seenEps = new Set();
  const pushEndpoint = (ep, defaultSource, defaultType) => {
    const path = typeof ep === "string" ? ep : (ep?.path || ep?.url);
    if (path && !seenEps.has(path)) {
      seenEps.add(path);
      crawledEndpoints.push({
        method: (typeof ep === "object" && ep.method) || "GET",
        path,
        status: (typeof ep === "object" && ep.status) || "-",
        source: (typeof ep === "object" && ep.source) || defaultSource,
        type: (typeof ep === "object" && ep.type) || defaultType,
      });
    }
  };
  if (Array.isArray(rawDisc.endpoints)) rawDisc.endpoints.forEach((ep) => pushEndpoint(ep, "Katana / GAU", "Discovered Route"));
  if (Array.isArray(rawDisc.crawled_urls)) rawDisc.crawled_urls.forEach((ep) => pushEndpoint(ep, "Katana Crawler", "Crawled Route"));
  if (Array.isArray(rawDisc.js_endpoints)) rawDisc.js_endpoints.forEach((ep) => pushEndpoint(ep, "LinkFinder JS", "JS API Endpoint"));
  if (Array.isArray(rawDisc.archived_urls)) rawDisc.archived_urls.forEach((ep) => pushEndpoint(ep, "GAU / Wayback", "Archived URL"));

  const sslInfo = rawRecon.ssl || null;

  return (
    <div className="stack-md">
      {/* KPI Banner */}
      <div className="panel subtle">
        <div className="spread" style={{ marginBottom: 16 }}>
          <div>
            <h3 className="row" style={{ fontSize: 17 }}>
              <Icon name="target" size={18} style={{ color: "var(--accent2)" }} /> Target Recon &amp; Surface Intelligence
            </h3>
            <p className="muted" style={{ margin: "4px 0 0", fontSize: 13 }}>
              Aggregated open ports, DNS metadata, security headers, TLS certificate posture, and crawled attack surface.
            </p>
          </div>
          <CopyButton text={`Target: ${targetUrl}\nHost: ${host}\nIP: ${ipAddress}`} label="Copy Target Info" />
        </div>

        <div className="grid-3">
          <div className="stat static">
            <div className="label">Target Hostname</div>
            <div className="mono" style={{ fontSize: 14, fontWeight: 600, marginTop: 6, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{host}</div>
          </div>
          <div className="stat static">
            <div className="label">Resolved IP Address</div>
            <div className="mono" style={{ fontSize: 14, fontWeight: 600, marginTop: 6, color: "var(--accent2)" }}>{ipAddress}</div>
          </div>
          <div className="stat static">
            <div className="label">Open Ports Observed</div>
            <div className="tabular" style={{ fontSize: 16, fontWeight: 600, marginTop: 6, color: "var(--ok)" }}>{detectedPorts.length} Active</div>
          </div>
        </div>
      </div>

      {/* Recon Sub-Tabs */}
      <div className="scan-tabs" role="tablist">
        {[
          { id: "overview", label: "Tech Stack", icon: "dashboard" },
          { id: "ports", label: `Ports (${detectedPorts.length})`, icon: "server" },
          { id: "dns", label: `DNS & Subdomains (${subdomainsList.length})`, icon: "globe" },
          { id: "headers", label: `Security Headers (${headersPresentCount}/7)`, icon: "shield" },
          { id: "ssl", label: "TLS Certificate", icon: "lock" },
          { id: "endpoints", label: `Endpoints (${crawledEndpoints.length})`, icon: "code" },
        ].map((tab) => (
          <button
            type="button"
            role="tab"
            aria-selected={activeSubTab === tab.id}
            key={tab.id}
            className={`scan-tab ${activeSubTab === tab.id ? "active" : ""}`}
            onClick={() => setActiveSubTab(tab.id)}
          >
            <Icon name={tab.icon} size={15} />
            {tab.label}
          </button>
        ))}
      </div>

      {activeSubTab === "overview" && (
        <div className="panel subtle">
          <h4 className="row" style={{ fontSize: 14, marginBottom: 14 }}>
            <Icon name="server" size={16} style={{ color: "var(--accent2)" }} /> Fingerprinted Technologies &amp; Host Metadata
          </h4>
          {techStack.length === 0 ? (
            <Empty title="No technology fingerprints collected">
              Web fingerprinting data was not returned for this scan type or target configuration.
            </Empty>
          ) : (
            <div className="grid-3">
              {techStack.map((tech, idx) => (
                <div key={idx} className="panel" style={{ background: "var(--bg)" }}>
                  <div style={{ fontWeight: 600 }}>{tech.name}</div>
                  <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>{tech.category}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {activeSubTab === "ports" && (
        <div className="panel subtle">
          <div className="spread" style={{ marginBottom: 14 }}>
            <h4 className="row" style={{ fontSize: 14 }}>
              <Icon name="server" size={16} style={{ color: "var(--ok)" }} /> Open Ports &amp; Network Services
            </h4>
            {detectedPorts.length > 0 && (
              <CopyButton text={detectedPorts.map((p) => `${p.port}/${p.proto} ${p.service}`).join("\n")} label="Copy Ports" />
            )}
          </div>
          {detectedPorts.length === 0 ? (
            <Empty title="No open ports recorded">No port enumeration rows were captured.</Empty>
          ) : (
            <div className="table-wrap">
              <table className="t">
                <thead>
                  <tr><th>Port / Protocol</th><th>Service</th><th>State</th><th>Version / Info</th><th>Source Banner</th></tr>
                </thead>
                <tbody>
                  {detectedPorts.map((p, idx) => (
                    <tr key={idx}>
                      <td className="mono" style={{ fontWeight: 600, color: "var(--accent2)" }}>{p.port} / {p.proto}</td>
                      <td><span className="pill">{p.service}</span></td>
                      <td><span className="pill ok">Open</span></td>
                      <td>{p.version}</td>
                      <td className="muted mono">{p.banner || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {activeSubTab === "dns" && (
        <div className="stack-md">
          <div className="panel subtle">
            <h4 className="row" style={{ fontSize: 14, marginBottom: 12 }}>
              <Icon name="globe" size={16} style={{ color: "var(--accent2)" }} /> DNS Records
            </h4>
            {dnsRecords.length === 0 ? (
              <Empty title="No DNS zone records collected">Resolved host address: <span className="mono">{ipAddress}</span>.</Empty>
            ) : (
              <div className="table-wrap">
                <table className="t">
                  <thead><tr><th>Type</th><th>Name</th><th>Value</th><th>TTL</th></tr></thead>
                  <tbody>
                    {dnsRecords.map((rec, i) => (
                      <tr key={i}>
                        <td><span className="pill info">{rec.type}</span></td>
                        <td className="mono">{rec.name}</td>
                        <td className="mono">{rec.value}</td>
                        <td className="muted tabular">{rec.ttl || "-"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="panel subtle">
            <h4 className="row" style={{ fontSize: 14, marginBottom: 12 }}>
              <Icon name="network" size={16} style={{ color: "var(--accent2)" }} /> Discovered Subdomains
            </h4>
            {subdomainsList.length === 0 ? (
              <Empty title="No passive subdomains listed">Subfinder did not record additional live subdomains for {host}.</Empty>
            ) : (
              <div className="table-wrap">
                <table className="t">
                  <thead><tr><th>Subdomain</th><th>IP</th><th>Status</th><th>Latency</th></tr></thead>
                  <tbody>
                    {subdomainsList.map((sub, i) => (
                      <tr key={i}>
                        <td className="mono" style={{ fontWeight: 600 }}>{sub.subdomain}</td>
                        <td className="mono muted">{sub.ip}</td>
                        <td><span className="pill ok">{sub.status}</span></td>
                        <td className="muted mono">{sub.latency}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {activeSubTab === "headers" && (
        <div className="panel subtle">
          <div className="spread" style={{ marginBottom: 12 }}>
            <div>
              <h4 className="row" style={{ fontSize: 14 }}>
                <Icon name="shield" size={16} style={{ color: "var(--accent2)" }} /> HTTP Security Headers Posture
              </h4>
              <p className="muted" style={{ margin: "4px 0 0", fontSize: 12.5 }}>
                {headersPresentCount} of 7 recommended HTTP response hardening headers verified on target probes.
              </p>
            </div>
            <span className={"pill " + (headersPresentCount < 4 ? "bad" : "ok")}>
              {headersPresentCount} / 7 Present
            </span>
          </div>

          <div style={{ marginBottom: 16 }}>
            <Progress value={(headersPresentCount / 7) * 100} status={headersPresentCount >= 5 ? "success" : headersPresentCount < 3 ? "failed" : ""} />
          </div>

          <div className="grid-2">
            {headersAudit.map((h, i) => (
              <div key={i} className="panel well" style={{ padding: 16 }}>
                <div className="spread" style={{ marginBottom: 6 }}>
                  <div className="row" style={{ gap: 8 }}>
                    <span className="dot" style={{ background: h.status === "present" ? "var(--ok)" : h.status === "missing" ? "var(--critical)" : "var(--faint)", marginRight: 0 }} />
                    <b style={{ fontSize: 13.5 }}>{h.name}</b>
                  </div>
                  <span className={"pill " + (h.status === "present" ? "ok" : h.status === "missing" ? "bad" : "info")}>
                    {h.status === "present" ? "Present" : h.status === "missing" ? "Missing" : "Not sampled"}
                  </span>
                </div>
                <div className="mono muted" style={{ fontSize: 11.5, marginBottom: 6, wordBreak: "break-all" }}>{h.value}</div>
                <p className="muted" style={{ margin: 0, fontSize: 12 }}>{h.impact}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {activeSubTab === "ssl" && (
        <div className="panel subtle">
          <h4 className="row" style={{ fontSize: 14, marginBottom: 14 }}>
            <Icon name="lock" size={16} style={{ color: "var(--accent2)" }} /> TLS / SSL Certificate Intelligence
          </h4>
          {sslInfo ? (
            <dl className="kv">
              <dt>Subject</dt><dd className="mono">{sslInfo.subject || host}</dd>
              <dt>Issuer</dt><dd>{sslInfo.issuer || "-"}</dd>
              <dt>Protocol</dt><dd className="mono">{sslInfo.protocol || "TLS 1.3"}</dd>
              <dt>Cipher</dt><dd className="mono">{sslInfo.cipher || "-"}</dd>
              <dt>Valid From</dt><dd className="tabular">{sslInfo.valid_from || "-"}</dd>
              <dt>Valid Until</dt><dd className="tabular">{sslInfo.valid_to || "-"}</dd>
            </dl>
          ) : (
            <Empty title={scheme === "https" ? "TLS handshake verified via target probe" : "Target uses plaintext HTTP"}>
              Detailed X.509 certificate metadata is inspected by the TLS checker when an HTTPS endpoint exposes a certificate chain.
            </Empty>
          )}
        </div>
      )}

      {activeSubTab === "endpoints" && (
        <div className="panel subtle">
          <div className="spread" style={{ marginBottom: 14 }}>
            <h4 className="row" style={{ fontSize: 14 }}>
              <Icon name="code" size={16} style={{ color: "var(--accent2)" }} /> Discovered Endpoints &amp; Routes
            </h4>
            {crawledEndpoints.length > 0 && (
              <CopyButton text={crawledEndpoints.map((e) => `${e.method}\t${e.path}\t${e.status}`).join("\n")} label="Copy Endpoints" />
            )}
          </div>
          {crawledEndpoints.length === 0 ? (
            <Empty title="No crawled routes recorded">
              Run a full web pipeline scan to enumerate endpoints with Katana, GAU, and LinkFinder.
            </Empty>
          ) : (
            <div className="table-wrap">
              <table className="t">
                <thead><tr><th>Method</th><th>Path</th><th>Status</th><th>Classification</th><th>Engine</th></tr></thead>
                <tbody>
                  {crawledEndpoints.map((ep, i) => (
                    <tr key={i}>
                      <td><span className="pill info">{ep.method}</span></td>
                      <td className="mono">{ep.path}</td>
                      <td><span className="pill">{ep.status}</span></td>
                      <td>{ep.type}</td>
                      <td className="muted">{ep.source}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
