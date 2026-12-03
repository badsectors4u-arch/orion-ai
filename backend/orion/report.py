"""Report generator. It only renders what is stored in the database: findings with the evidence captured by the
tools, the hosts that were seen, and the authorization record. It never calls an AI and never adds findings."""
import csv
import html
import io
import re
from orion.scoring import SEVERITIES

SEV_COLOR = {"critical": "#E5484D", "high": "#F97316", "medium": "#EAB308", "low": "#5FA8FF", "info": "#747E95"}
SEV_BG = {
    "critical": "rgba(229, 72, 77, 0.14)",
    "high": "rgba(249, 115, 22, 0.14)",
    "medium": "rgba(234, 179, 8, 0.14)",
    "low": "rgba(95, 168, 255, 0.14)",
    "info": "rgba(116, 126, 149, 0.14)",
}
_E = html.escape


def _order(findings: list) -> list:
    return sorted(
        findings,
        key=lambda f: (
            SEVERITIES.index(f["severity"]) if f["severity"] in SEVERITIES else 9,
            f.get("asset", ""),
            f.get("port") or 0,
        ),
    )


def _csv_safe(value) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def render_csv(findings: list) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "status", "asset", "port", "title", "tool", "cve", "evidence", "remediation"])
    for f in _order(findings):
        w.writerow([
            _csv_safe(x)
            for x in (
                f["severity"],
                f.get("status", "open"),
                f.get("asset"),
                f.get("port"),
                f["title"],
                f.get("tool"),
                f.get("cve") or "",
                f.get("evidence"),
                f.get("remediation"),
            )
        ])
    return buf.getvalue()


def _strip_md_inline(text: str) -> str:
    s = re.sub(r"\*\*(.*?)\*\*", r"\1", str(text or ""))
    s = re.sub(r"`([^`]*)`", r"\1", s)
    return s.strip()


def _parse_structured_finding(raw_desc: str, raw_evidence: str) -> dict:
    """Converts Markdown finding dossiers (or plain descriptions) into structured sections without leaking raw syntax."""
    lines = str(raw_desc or "").splitlines()
    sections: list[tuple[str, list[str]]] = []
    cur_h = ""
    buf: list[str] = []

    for ln in lines:
        m = re.match(r"^\s*#{2,4}\s+(.+)$", ln)
        if m:
            if cur_h or buf:
                sections.append((_strip_md_inline(cur_h), buf))
            cur_h = re.sub(r"[^\x20-\x7E]", "", m.group(1)).strip()
            buf = []
        else:
            buf.append(ln)
    if cur_h or buf:
        sections.append((_strip_md_inline(cur_h), buf))

    location_kvs: list[tuple[str, str]] = []
    proof_kvs: list[tuple[str, str]] = []
    scoring_kvs: list[tuple[str, str]] = []
    mechanics: list[str] = []
    cvss_vector = ""
    cvss_score_str = ""
    cwe_str = ""

    def _extract_kvs(block_lines: list[str]) -> tuple[list[tuple[str, str]], list[str]]:
        kvs: list[tuple[str, str]] = []
        prose: list[str] = []
        for ln in block_lines:
            km = re.match(r"^\s*[-*]\s+\*\*([^*]+)\*\*\s*:\s*(.+)$", ln)
            if km:
                kvs.append((_strip_md_inline(km.group(1)), _strip_md_inline(km.group(2))))
            else:
                cleaned = _strip_md_inline(ln)
                if cleaned:
                    prose.append(cleaned)
        return kvs, prose

    for heading, body_lines in sections:
        h_low = heading.lower()
        kvs, prose = _extract_kvs(body_lines)
        if "location" in h_low:
            location_kvs.extend(kvs)
        elif "exploitation" in h_low or "proof" in h_low or "payload" in h_low:
            for k, v in kvs:
                if "vector" in k.lower() and v.startswith("CVSS:"):
                    cvss_vector = v
                else:
                    proof_kvs.append((k, v))
        elif "severity" in h_low or "scoring" in h_low:
            for k, v in kvs:
                k_low = k.lower()
                if "score" in k_low:
                    cvss_score_str = v
                elif "taxonomy" in k_low or "classification" in k_low:
                    cwe_str = v
                else:
                    scoring_kvs.append((k, v))
        else:
            for k, v in kvs:
                proof_kvs.append((k, v))
            mechanics.extend(prose)

    # Clean raw_evidence similarly
    ev_lines = str(raw_evidence or "").splitlines()
    ev_kvs, ev_prose = _extract_kvs(ev_lines)
    for k, v in ev_kvs:
        if "vector" in k.lower() and v.startswith("CVSS:"):
            if not cvss_vector:
                cvss_vector = v
        elif (k, v) not in proof_kvs:
            proof_kvs.append((k, v))

    return {
        "location_kvs": location_kvs,
        "proof_kvs": proof_kvs,
        "scoring_kvs": scoring_kvs,
        "mechanics": "\n".join(mechanics).strip(),
        "evidence_plain": "\n".join(ev_prose).strip() if ev_prose else _strip_md_inline(raw_evidence),
        "cvss_vector": cvss_vector,
        "cvss_score": cvss_score_str,
        "cwe": cwe_str,
    }


def _render_kv_grid(pairs: list[tuple[str, str]]) -> str:
    if not pairs:
        return ""
    cells = "".join(
        f'<div class="kv-item"><span class="kv-k">{_E(k)}</span><span class="kv-v mono">{_E(v)}</span></div>'
        for k, v in pairs
    )
    return f'<div class="kv-grid">{cells}</div>'


def render_html(ctx: dict) -> str:
    s = ctx["scan"]
    auth = ctx.get("authorization") or {}
    findings = _order(ctx["findings"])
    hosts = ctx.get("hosts", [])
    counts = {sev: sum(1 for f in findings if f["severity"] == sev) for sev in SEVERITIES}
    total_findings = len(findings)
    score = s.get("score")
    score_val = int(score) if score is not None else 100
    score_color = "#3DD68C" if score_val >= 80 else ("#EAB308" if score_val >= 50 else "#E5484D")

    kpi_cards = "".join(
        f'<div class="kpi" style="border-top:3px solid {SEV_COLOR[k]}">'
        f'<b style="color:{SEV_COLOR[k]}">{v}</b>'
        f'<span>{_E(k.upper())}</span></div>'
        for k, v in counts.items()
    )

    finding_cards = []
    for idx, f in enumerate(findings, start=1):
        sev = str(f.get("severity", "info")).lower()
        sev_col = SEV_COLOR.get(sev, "#747E95")
        sev_bg = SEV_BG.get(sev, "rgba(116,126,149,0.14)")
        asset_loc = f"{f.get('asset', '')}" + (f":{f['port']}" if f.get("port") else "")
        parsed = _parse_structured_finding(f.get("description", ""), f.get("evidence", ""))
        cve_badge = f.get("cve") or parsed.get("cwe") or ""
        remed_text = _strip_md_inline(f.get("remediation", ""))

        loc_block = (
            f'<div class="sec"><div class="sec-lbl">1. Location &amp; Endpoint Surface</div>{_render_kv_grid(parsed["location_kvs"])}</div>'
            if parsed["location_kvs"] else ""
        )
        mech_block = (
            f'<div class="sec"><div class="sec-lbl">2. Technical Analysis &amp; Mechanics</div>'
            f'<p class="mech">{_E(parsed["mechanics"])}</p></div>'
            if parsed["mechanics"] else ""
        )
        proof_parts = []
        if parsed["proof_kvs"]:
            proof_parts.append(_render_kv_grid(parsed["proof_kvs"]))
        if parsed["evidence_plain"] and not parsed["proof_kvs"]:
            proof_parts.append(f'<pre class="ev-code">{_E(parsed["evidence_plain"])}</pre>')
        elif parsed["evidence_plain"] and parsed["evidence_plain"] not in str(parsed["proof_kvs"]):
            proof_parts.append(f'<pre class="ev-code" style="margin-top:8px">{_E(parsed["evidence_plain"])}</pre>')
        if parsed["cvss_vector"]:
            proof_parts.append(f'<div class="vector-chip mono">{_E(parsed["cvss_vector"])}</div>')

        proof_block = (
            f'<div class="sec"><div class="sec-lbl">3. Exploitation Proof &amp; Captured Evidence ({_E(f.get("tool", "orion"))})</div>'
            + "".join(proof_parts)
            + "</div>"
            if proof_parts else ""
        )

        fix_block = (
            f'<div class="sec fix-box"><div class="sec-lbl" style="color:#3DD68C">4. Remediation &amp; Hardening</div>'
            f'<p>{_E(remed_text)}</p></div>'
            if remed_text else ""
        )

        cve_chip = f'<span class="chip mono">{_E(cve_badge)}</span>' if cve_badge else ""
        score_chip = f'<span class="chip mono">{_E(parsed["cvss_score"])}</span>' if parsed["cvss_score"] else ""

        finding_cards.append(
            f'<article class="fcard" style="border-left:4px solid {sev_col}">'
            f'  <div class="fhead">'
            f'    <div class="fhead-left">'
            f'      <span class="badge" style="background:{sev_bg};color:{sev_col};border-color:{sev_col}44">{_E(sev.upper())}</span>'
            f'      <span class="fidx mono">#{idx:02d}</span>'
            f'      <h3>{_E(f.get("title", ""))}</h3>'
            f'    </div>'
            f'    <div class="fhead-right">'
            f'      {cve_chip}'
            f'      {score_chip}'
            f'      <span class="chip">{_E(f.get("status", "open").upper())}</span>'
            f'    </div>'
            f'  </div>'
            f'  <div class="fmeta mono">Asset: {_E(asset_loc or "target")} &nbsp;•&nbsp; Engine: {_E(f.get("tool", "orion"))}</div>'
            f'  <div class="fbody">{loc_block}{mech_block}{proof_block}{fix_block}</div>'
            f'</article>'
        )

    findings_html = "\n".join(finding_cards) if finding_cards else '<div class="empty">No findings were recorded for this scan.</div>'

    host_rows = "".join(
        f'<tr><td class="mono">{_E(h["ip"])}</td><td>{_E(h.get("hostname", "") or "-")}</td>'
        f'<td>{_E(h.get("device_type", "") or "-")}</td>'
        f'<td class="mono">{_E(", ".join(str(p["port"]) for p in h.get("ports", [])) or "-")}</td></tr>'
        for h in hosts
    )
    hosts_html = (
        f'<section class="panel"><h2>Discovered Hosts ({len(hosts)})</h2>'
        f'<table><thead><tr><th>IP Address</th><th>Hostname</th><th>Type (Inferred)</th><th>Open TCP Ports</th></tr></thead>'
        f'<tbody>{host_rows}</tbody></table></section>'
        if hosts else ""
    )

    steps = "".join(
        f'<li><b>{_E(st.get("title", ""))}</b> <span class="chip mono">{_E(st.get("tool", ""))}</span>'
        f'<div class="muted">{_E(st.get("description", ""))}</div></li>'
        for st in (s.get("plan") or {}).get("steps", [])
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<title>Orion Executive Report — {_E(s.get('target', ''))}</title>
<style>
  :root {{ color-scheme: dark; }}
  * {{ box-sizing: border-box; }}
  body {{ font: 14px/1.6 system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif; background: #070B17; color: #E8EBF4; max-width: 1080px; margin: 0 auto; padding: 28px 20px 60px; }}
  .mono {{ font-family: ui-monospace, 'Cascadia Code', Menlo, Consolas, monospace; }}
  .muted {{ color: #8A94A8; font-size: 12.5px; }}
  .hero {{ background: linear-gradient(135deg, #10172B 0%, #0B1120 100%); border: 1px solid #1E2945; border-top: 3px solid #2F6FED; border-radius: 14px; padding: 24px 28px; display: flex; justify-content: space-between; gap: 20px; align-items: center; flex-wrap: wrap; }}
  .brand-kicker {{ font-size: 11px; letter-spacing: 0.14em; text-transform: uppercase; color: #5FA8FF; font-weight: 700; margin-bottom: 6px; }}
  h1 {{ margin: 0 0 6px; font-size: 24px; color: #F8FAFC; font-weight: 700; }}
  .score-box {{ background: #070B17; border: 1px solid #1E2945; border-radius: 12px; padding: 14px 22px; text-align: center; min-width: 148px; }}
  .score-num {{ font-size: 32px; font-weight: 700; line-height: 1.1; color: {score_color}; }}
  .score-lbl {{ font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase; color: #8A94A8; margin-top: 4px; }}
  .meta-strip {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; margin-top: 16px; }}
  .meta-cell {{ background: #0E1526; border: 1px solid #1B2440; border-radius: 10px; padding: 10px 14px; }}
  .meta-cell span {{ display: block; font-size: 11px; color: #7C879E; text-transform: uppercase; letter-spacing: 0.06em; }}
  .meta-cell b {{ font-size: 13px; color: #E2E8F0; word-break: break-all; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 10px; margin: 18px 0 24px; }}
  .kpi {{ background: #0E1526; border: 1px solid #1B2440; border-radius: 10px; padding: 12px 10px; text-align: center; }}
  .kpi b {{ display: block; font-size: 24px; line-height: 1.2; }}
  .kpi span {{ font-size: 11px; color: #8A94A8; letter-spacing: 0.06em; }}
  .panel {{ background: #0E1526; border: 1px solid #1B2440; border-radius: 12px; padding: 18px 20px; margin-bottom: 18px; }}
  h2 {{ margin: 0 0 12px; font-size: 16px; color: #93C5FD; display: flex; align-items: center; gap: 8px; }}
  .fcard {{ background: #0E1526; border: 1px solid #1E2945; border-radius: 12px; margin-bottom: 16px; overflow: hidden; page-break-inside: avoid; }}
  .fhead {{ display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 14px 18px; background: #121A30; border-bottom: 1px solid #1B2440; flex-wrap: wrap; }}
  .fhead-left {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
  .fhead h3 {{ margin: 0; font-size: 15.5px; color: #F8FAFC; }}
  .fhead-right {{ display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }}
  .badge {{ font-size: 11px; font-weight: 700; padding: 3px 9px; border-radius: 99px; border: 1px solid transparent; letter-spacing: 0.04em; }}
  .chip {{ font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 6px; background: #19223C; border: 1px solid #2A375D; color: #CBD5E1; }}
  .fidx {{ color: #64748B; font-size: 12px; font-weight: 700; }}
  .fmeta {{ padding: 8px 18px; font-size: 12px; color: #94A3B8; background: #0B1120; border-bottom: 1px solid #172038; }}
  .fbody {{ padding: 16px 18px; display: flex; flex-direction: column; gap: 14px; }}
  .sec {{ background: #0A0F1E; border: 1px solid #1A233D; border-radius: 9px; padding: 12px 14px; }}
  .sec-lbl {{ font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.06em; color: #5FA8FF; font-weight: 700; margin-bottom: 8px; }}
  .kv-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 8px; }}
  .kv-item {{ background: #10172B; border: 1px solid #1D2846; border-radius: 7px; padding: 8px 10px; }}
  .kv-k {{ display: block; font-size: 10.5px; color: #8A94A8; text-transform: uppercase; letter-spacing: 0.04em; }}
  .kv-v {{ font-size: 12px; color: #E2E8F0; word-break: break-word; }}
  .mech {{ margin: 0; color: #CBD5E1; font-size: 13px; white-space: pre-wrap; }}
  .ev-code {{ margin: 0; background: #050811; border: 1px solid #1B2440; border-radius: 7px; padding: 10px 12px; color: #7DD3FC; font-family: ui-monospace, Menlo, monospace; font-size: 12px; white-space: pre-wrap; word-break: break-word; }}
  .vector-chip {{ margin-top: 8px; display: inline-block; font-size: 11.5px; padding: 4px 10px; border-radius: 6px; background: #131D36; border: 1px solid #283A66; color: #93C5FD; }}
  .fix-box {{ border-color: rgba(61, 214, 140, 0.35); background: rgba(61, 214, 140, 0.06); }}
  .fix-box p {{ margin: 0; color: #E2E8F0; font-size: 13px; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ border-bottom: 1px solid #1B2440; padding: 9px 10px; text-align: left; font-size: 13px; }}
  th {{ color: #94A3B8; font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.05em; }}
  ol.steps {{ margin: 0; padding-left: 20px; display: flex; flex-direction: column; gap: 8px; }}
  .empty {{ padding: 20px; text-align: center; color: #94A3B8; background: #0E1526; border: 1px solid #1B2440; border-radius: 10px; }}
  @media (max-width: 700px) {{ .kpi-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }} }}
  @media print {{ body {{ background: #070B17; color: #E8EBF4; padding: 10px; }} }}
</style>
</head>
<body>
  <header class="hero">
    <div>
      <div class="brand-kicker">Orion Autonomous Security Platform</div>
      <h1>Executive Security Assessment Report</h1>
      <div class="muted">{_E(ctx.get('org_name', ''))} &nbsp;•&nbsp; Generated {_E(ctx.get('generated_at', ''))}</div>
    </div>
    <div class="score-box">
      <div class="score-num">{score_val}<span style="font-size:15px;color:#8A94A8">/100</span></div>
      <div class="score-lbl">Security Posture Score</div>
    </div>
  </header>

  <div class="meta-strip">
    <div class="meta-cell"><span>Target Surface</span><b class="mono">{_E(s.get('target', ''))}</b></div>
    <div class="meta-cell"><span>Assessment Type / Status</span><b>{_E(str(s.get('kind', '')).upper())} · {_E(str(s.get('status', '')).upper())}</b></div>
    <div class="meta-cell"><span>Executed Window</span><b>{_E(str(s.get('started_at', '-') or '-'))} → {_E(str(s.get('finished_at', '-') or '-'))}</b></div>
    <div class="meta-cell"><span>Governance Attribution</span><b>Req: {_E(s.get('created_by', '') or '-')} · Appr: {_E(s.get('approved_by', '') or '-')}</b></div>
  </div>

  <div class="kpi-grid">{kpi_cards}</div>

  <section class="panel">
    <h2>Authorization &amp; Scope Attestation</h2>
    <p style="margin:0;color:#CBD5E1;font-size:13px">
      Authorized Target: <b class="mono">{_E(str(auth.get('value', 'n/a')))}</b> &nbsp;•&nbsp;
      Attested by: <b>{_E(str(auth.get('attested_by', 'n/a')))}</b> on {_E(str(auth.get('attested_at', 'n/a')))} &nbsp;•&nbsp;
      Basis: <b>{_E(str(auth.get('approval_basis', 'n/a')))}</b> &nbsp;•&nbsp;
      Note: {_E(str(auth.get('attestation_note', '')) or 'none')}
    </p>
  </section>

  <h2>Detailed Vulnerability Dossiers ({total_findings})</h2>
  {findings_html}

  {hosts_html}

  <section class="panel">
    <h2>Execution Methodology</h2>
    <ol class="steps">{steps}</ol>
  </section>

  <section class="panel">
    <h2>Methodology &amp; Disclaimer</h2>
    <p class="muted" style="margin:0">
      Every finding above was produced by a scanning tool and includes the evidence it captured. No finding is written by an AI.
      The score is a fixed formula over the findings (critical 15, high 8, medium 3, low 1 points deducted from 100).
      Device types and the network map are inferred from open ports and vendor data. A scan only covers what answered at the time.
    </p>
  </section>
</body>
</html>"""
