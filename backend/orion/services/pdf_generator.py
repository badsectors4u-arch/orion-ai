"""
Orion Security Platform — Executive Dark-Themed PDF Report Generator.

PURPOSE: Generates a high-end, cyberpunk/enterprise dark-mode branded security assessment PDF report
matching Orion's official dark blue identity (#060a12, #0f172a, cyan #00f2fe, red #e84057),
detailing discovered vulnerabilities, AI risk scores, remediation guidelines, and executive summaries.
"""
from __future__ import annotations

import io
import logging
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)

# Dark Theme Brand Colors (Aligned with Orion Midnight Identity)
COLOR_BG_DARK = "#0A0E1A"
COLOR_PANEL_DARK = "#111729"
COLOR_ROW_ALT = "#141B30"
COLOR_BORDER = "#1B2440"
COLOR_TEXT_PRIMARY = "#E8EBF4"
COLOR_TEXT_SECONDARY = "#AEB6C9"
COLOR_TEXT_MUTED = "#747E95"

COLOR_ACCENT_CYAN = "#5FA8FF"
COLOR_ACCENT_RED = "#2F6FED"
COLOR_CRITICAL = "#E5484D"
COLOR_HIGH = "#F97316"
COLOR_MEDIUM = "#EAB308"
COLOR_LOW = "#5FA8FF"
COLOR_INFO = "#747E95"


def _draw_dark_background(canvas: Any, doc: Any) -> None:
    """Renders the executive dark midnight background and branding on every PDF page."""
    canvas.saveState()
    # 1. Fill entire page with Orion Dark Blue (#060a12)
    from reportlab.lib.colors import HexColor
    canvas.setFillColor(HexColor(COLOR_BG_DARK))
    canvas.rect(0, 0, doc.pagesize[0], doc.pagesize[1], fill=1, stroke=0)

    # 2. Draw Top Cyan Brand Line
    canvas.setFillColor(HexColor(COLOR_ACCENT_CYAN))
    canvas.rect(0, doc.pagesize[1] - 4, doc.pagesize[0], 4, fill=1, stroke=0)

    # 3. Draw Bottom Confidentiality Footer
    canvas.setFillColor(HexColor(COLOR_TEXT_MUTED))
    canvas.setFont("Helvetica", 8)
    canvas.drawString(36, 18, "ORION AI SECURITY ASSESSMENT — CONFIDENTIAL EXECUTIVE REPORT")
    canvas.drawRightString(doc.pagesize[0] - 36, 18, f"Page {canvas.getPageNumber()}")
    canvas.restoreState()


async def generate_pdf_report(scan_result: dict[str, Any], target_url: str) -> bytes:
    """
    Generates a professional executive dark-mode security report as PDF bytes.
    Accepts raw dict or ScanResult model.
    """
    try:
        from reportlab.lib.colors import HexColor, white
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import inch
        from reportlab.platypus import (
            HRFlowable,
            KeepTogether,
            PageBreak,
            Paragraph,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )
    except ImportError:
        logger.error("ReportLab is not installed. Returning fallback text PDF.")
        return _generate_fallback_pdf(scan_result, target_url)

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36
    )

    styles = getSampleStyleSheet()

    # Dark Theme Typography Styles
    title_style = ParagraphStyle(
        "OrionTitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=24,
        leading=30,
        textColor=HexColor(COLOR_TEXT_PRIMARY)
    )
    subtitle_style = ParagraphStyle(
        "OrionSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=11,
        leading=15,
        textColor=HexColor(COLOR_ACCENT_CYAN)
    )
    h1_style = ParagraphStyle(
        "OrionH1",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=15,
        leading=19,
        textColor=HexColor(COLOR_TEXT_PRIMARY),
        spaceAfter=10
    )
    h2_style = ParagraphStyle(
        "OrionH2",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=16,
        textColor=HexColor("#38bdf8"),
        spaceAfter=6
    )
    body_style = ParagraphStyle(
        "OrionBody",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=9.5,
        leading=14,
        textColor=HexColor(COLOR_TEXT_SECONDARY)
    )
    code_style = ParagraphStyle(
        "OrionCode",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=8,
        leading=11,
        textColor=HexColor(COLOR_ACCENT_CYAN)
    )

    story: list[Any] = []

    # Extract Data from Scan Result
    vulns: list[dict[str, Any]] = scan_result.get("vulnerabilities", [])
    if hasattr(vulns, "model_dump"):
        vulns = vulns.model_dump()

    ai_analysis = scan_result.get("ai_analysis", {})
    if hasattr(ai_analysis, "model_dump"):
        ai_analysis = ai_analysis.model_dump()

    raw_risk = scan_result.get("risk_score")
    if raw_risk is None and isinstance(ai_analysis, dict):
        raw_risk = ai_analysis.get("risk_score")
    risk_score = float(raw_risk if raw_risk is not None else 0.0)
    summary_text = ai_analysis.get("summary", "Automated multi-phase security assessment completed.")
    recommendations: list[str] = ai_analysis.get("top_recommendations", [])
    scan_date = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # Count Severities
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for v in vulns:
        s = str(v.get("severity", "info")).lower()
        if s in sev_counts:
            sev_counts[s] += 1
        else:
            sev_counts["info"] += 1

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    sorted_vulns: list[dict[str, Any]] = sorted(
        vulns,
        key=lambda x: severity_order.get(str(x.get("severity", "info")).lower(), 99),
    ) if vulns else []

    # ──────────────────────────────────────────────────────────────────
    # PAGE 1: EXECUTIVE COVER PAGE (DARK BLUE BRANDED)
    # ──────────────────────────────────────────────────────────────────
    story.append(Spacer(1, 15))
    story.append(Paragraph("ORION AUTONOMOUS SECURITY PLATFORM", subtitle_style))
    story.append(Paragraph("Executive Vulnerability Assessment Report", title_style))
    story.append(HRFlowable(width="100%", thickness=2, color=HexColor(COLOR_ACCENT_RED), spaceAfter=20, spaceBefore=8))

    # Target & Meta Box (Dark Navy Panel)
    meta_data = [
        [Paragraph("<font color='#5FA8FF'><b>Target Assessment URL:</b></font>", body_style), Paragraph(f"<font color='#E8EBF4'><b>{target_url}</b></font>", body_style)],
        [Paragraph("<b>Report Generated On:</b>", body_style), Paragraph(scan_date, body_style)],
        [Paragraph("<b>Total Findings Identified:</b>", body_style), Paragraph(f"<b>{len(vulns)}</b> vulnerabilities detected", body_style)],
        [Paragraph("<b>Scanners Deployed:</b>", body_style), Paragraph(", ".join(scan_result.get("tools_used", ["Nmap", "Katana", "Nuclei", "SQLMap", "Deep Hunter"])), body_style)],
    ]
    meta_table = Table(meta_data, colWidths=[2.2 * inch, 4.8 * inch])
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), HexColor(COLOR_PANEL_DARK)),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("BOX", (0, 0), (-1, -1), 1, HexColor(COLOR_BORDER)),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, HexColor(COLOR_BORDER)),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 24))

    # Risk Score Big Callout
    risk_color_hex = COLOR_CRITICAL if risk_score >= 70 else (COLOR_MEDIUM if risk_score >= 30 else "#22c55e")
    risk_level_label = "CRITICAL RISK" if risk_score >= 70 else ("ELEVATED RISK" if risk_score >= 30 else "LOW RISK")

    score_table_data = [
        [
            Paragraph(f"<font size=10 color='#94a3b8'>OVERALL SECURITY RISK SCORE</font><br/><br/>"
                      f"<font size=42 color='{risk_color_hex}'><b>{risk_score:.1f}</b></font>"
                      f"<font size=16 color='#9ca3af'> / 100</font><br/><br/>"
                      f"<font size=12 color='{risk_color_hex}'><b>● {risk_level_label}</b></font>", body_style)
        ]
    ]
    score_table = Table(score_table_data, colWidths=[7.0 * inch])
    score_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), HexColor(COLOR_ROW_ALT)),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 18),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 18),
        ("BOX", (0, 0), (-1, -1), 2, HexColor(risk_color_hex)),
    ]))
    story.append(score_table)
    story.append(Spacer(1, 20))

    # Severity Counts Grid
    sev_row_data = [
        [
            Paragraph(f"<font color='{COLOR_CRITICAL}'><b>Critical</b></font><br/><font size=18 color='#ffffff'><b>{sev_counts['critical']}</b></font>", body_style),
            Paragraph(f"<font color='{COLOR_HIGH}'><b>High</b></font><br/><font size=18 color='#ffffff'><b>{sev_counts['high']}</b></font>", body_style),
            Paragraph(f"<font color='{COLOR_MEDIUM}'><b>Medium</b></font><br/><font size=18 color='#ffffff'><b>{sev_counts['medium']}</b></font>", body_style),
            Paragraph(f"<font color='{COLOR_LOW}'><b>Low</b></font><br/><font size=18 color='#ffffff'><b>{sev_counts['low']}</b></font>", body_style),
            Paragraph(f"<font color='{COLOR_INFO}'><b>Info</b></font><br/><font size=18 color='#ffffff'><b>{sev_counts['info']}</b></font>", body_style),
        ]
    ]
    sev_table = Table(sev_row_data, colWidths=[1.4 * inch] * 5)
    sev_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), HexColor(COLOR_PANEL_DARK)),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("PADDING", (0, 0), (-1, -1), 10),
        ("BOX", (0, 0), (-1, -1), 1, HexColor(COLOR_BORDER)),
        ("INNERGRID", (0, 0), (-1, -1), 1, HexColor(COLOR_BORDER)),
    ]))
    story.append(sev_table)

    story.append(PageBreak())

    # ──────────────────────────────────────────────────────────────────
    # PAGE 2: EXECUTIVE SUMMARY & AI ANALYSIS
    # ──────────────────────────────────────────────────────────────────
    story.append(Paragraph("1. Executive Briefing & AI Synthesis", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=HexColor(COLOR_BORDER), spaceAfter=12))
    story.append(Paragraph(summary_text, body_style))
    story.append(Spacer(1, 14))

    if recommendations:
        story.append(Paragraph("Key Remediation Priorities (Action Plan):", h2_style))
        for idx, rec in enumerate(recommendations, start=1):
            story.append(Paragraph(f"<font color='#5FA8FF'><b>{idx}.</b></font> {rec}", body_style))
            story.append(Spacer(1, 4))
        story.append(Spacer(1, 14))

    # Findings Table Overview
    story.append(Paragraph("2. Discovered Vulnerabilities Roster", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=HexColor(COLOR_BORDER), spaceAfter=12))

    if not vulns:
        story.append(Paragraph("No vulnerabilities were identified for this target.", body_style))
    else:
        table_headers = ["#", "Severity", "Finding Title", "Service / Port", "CVE / CWE"]
        table_rows = [table_headers]

        for i, v in enumerate(sorted_vulns, start=1):
            sev = str(v.get("severity", "info")).upper()
            title = str(v.get("title", "Untitled"))[:45]
            service_port = f"{v.get('service', 'http')} :{v.get('port', 80)}".strip()
            cve = str(v.get("cve_id") or v.get("cve") or "N/A")
            table_rows.append([str(i), sev, title, service_port, cve])

        vuln_summary_table = Table(table_rows, colWidths=[0.4 * inch, 1.0 * inch, 3.4 * inch, 1.2 * inch, 1.0 * inch])
        vuln_summary_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), HexColor("#162238")),
            ("TEXTCOLOR", (0, 0), (-1, 0), white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, 0), 8.5),
            ("BOTTOMPADDING", (0, 0), (-1, 0), 6),
            ("TOPPADDING", (0, 0), (-1, 0), 6),
            ("BACKGROUND", (0, 1), (-1, -1), HexColor(COLOR_ROW_ALT)),
            ("TEXTCOLOR", (0, 1), (-1, -1), HexColor(COLOR_TEXT_SECONDARY)),
            ("GRID", (0, 0), (-1, -1), 0.5, HexColor(COLOR_BORDER)),
            ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
            ("FONTSIZE", (0, 1), (-1, -1), 8),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        story.append(vuln_summary_table)

    story.append(PageBreak())

    # ──────────────────────────────────────────────────────────────────
    # PAGE 3+: DETAILED TECHNICAL FINDINGS (DARK BLUE DOSSIER FORMAT)
    # ──────────────────────────────────────────────────────────────────
    story.append(Paragraph("3. Detailed Vulnerability Dossiers & Fixes", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=HexColor(COLOR_BORDER), spaceAfter=14))

    import html

    for idx, v in enumerate(sorted_vulns, start=1):
        sev_color = HexColor(COLOR_CRITICAL) if str(v.get("severity")).lower() == "critical" else HexColor(COLOR_HIGH if str(v.get("severity")).lower() == "high" else COLOR_MEDIUM)
        item_story = []
        safe_title = html.escape(str(v.get('title', 'Unknown')))
        item_story.append(
            Paragraph(f"<b>#{idx}. {safe_title}</b> "
                      f"[<font color='{sev_color}'><b>{str(v.get('severity', 'info')).upper()}</b></font>]", h2_style)
        )

        score_val = v.get("cvss_score")
        score_badge = f" | <b>CVSS v3.1:</b> <font color='{sev_color}'><b>{score_val:.1f}</b></font>" if score_val is not None else ""
        safe_service = html.escape(str(v.get('service', 'HTTP')))
        safe_cve = html.escape(str(v.get('cve_id') or v.get('cve') or 'N/A'))
        details_text = (
            f"<b>Service:</b> {safe_service} | "
            f"<b>Port:</b> {v.get('port', 80)} | "
            f"<b>Classification:</b> {safe_cve}"
            f"{score_badge}"
        )
        item_story.append(Paragraph(details_text, body_style))
        item_story.append(Spacer(1, 6))

        if v.get("description"):
            import re as _re

            raw_desc = html.escape(str(v.get("description", "")))
            replacements = [
                ("### Vulnerability Location", "<br/><font color='#5FA8FF'><b>1. Vulnerability Location</b></font>"),
                ("### Exploitation Proof &amp; Payload", "<br/><font color='#E5484D'><b>2. Exploitation Proof &amp; Payload</b></font>"),
                ("### Technical Analysis &amp; Vulnerability Mechanics", "<br/><font color='#5FA8FF'><b>3. Technical Analysis &amp; Mechanics</b></font>"),
                ("### Threat Severity &amp; CVSS v3.1 Scoring", "<br/><font color='#EAB308'><b>4. Threat Severity &amp; CVSS v3.1 Scoring</b></font>"),
            ]
            desc_html = raw_desc
            for src_h, dst_h in replacements:
                desc_html = desc_html.replace(src_h, dst_h)
            desc_html = _re.sub(r"###\s+([^\n]+)", r"<br/><font color='#5FA8FF'><b>\1</b></font>", desc_html)
            desc_html = _re.sub(r"\*\*(.*?)\*\*", r"<b>\1</b>", desc_html)
            desc_html = _re.sub(r"`([^`]*)`", r"<font face='Courier' color='#7DD3FC'>\1</font>", desc_html)
            desc_html = desc_html.replace("\n- ", "<br/>• ").replace("\n", "<br/>")
            item_story.append(Paragraph(desc_html, body_style))
            item_story.append(Spacer(1, 6))

        steps = v.get("remediation_steps", [])
        if steps:
            item_story.append(Paragraph("<font color='#22c55e'><b>Actionable Remediation Code:</b></font>", body_style))
            for step in steps:
                safe_step = html.escape(str(step))
                item_story.append(Paragraph(f"• {safe_step}", code_style))
                item_story.append(Spacer(1, 2))

        item_story.append(Spacer(1, 8))
        item_story.append(HRFlowable(width="100%", thickness=0.5, color=HexColor(COLOR_BORDER), spaceAfter=12))
        story.append(KeepTogether(item_story))

    # Build PDF with Dark Blue Background callback on every page
    doc.build(story, onFirstPage=_draw_dark_background, onLaterPages=_draw_dark_background)
    pdf_bytes = buffer.getvalue()
    buffer.close()
    return pdf_bytes


def _generate_fallback_pdf(scan_result: dict[str, Any], target_url: str) -> bytes:
    """Fallback minimal PDF generator if ReportLab encounters an issue."""
    output = io.BytesIO()
    timestamp = datetime.now(timezone.utc).isoformat()
    content = f"""%PDF-1.4
1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj
2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj
3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj
4 0 obj << /Length 200 >> stream
BT
/F1 16 Tf
50 700 Td
(Orion Security Platform - Executive Report) Tj
/F1 10 Tf
0 -30 Td
(Target: {target_url}) Tj
0 -20 Td
(Date: {timestamp}) Tj
0 -20 Td
(Risk Score: {scan_result.get('risk_score', 'N/A')}) Tj
0 -20 Td
(Total Findings: {len(scan_result.get('vulnerabilities', []))}) Tj
ET
endstream endobj
5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj
xref
0 6
0000000000 65535 f 
0000000009 00000 n 
0000000058 00000 n 
0000000115 00000 n 
0000000244 00000 n 
0000000494 00000 n 
trailer << /Size 6 /Root 1 0 R >>
startxref
568
%%EOF
"""
    output.write(content.encode("utf-8"))
    return output.getvalue()
