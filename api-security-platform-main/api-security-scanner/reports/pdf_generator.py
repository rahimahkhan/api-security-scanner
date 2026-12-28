import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config.logging_config import logger
from config.settings import REPORTS_DIR

class PDFReportGenerator:
    """
    Generates a professional PDF report using reportlab for API security scan sessions.
    """

    def __init__(self, output_dir: str = None):
        self.output_dir = Path(output_dir) if output_dir else Path(REPORTS_DIR)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(self, session_data: Dict[str, Any], findings: List[Dict[str, Any]],
                 top_risks: List[Dict[str, Any]] = None,
                 endpoint_groups: List[Dict[str, Any]] = None) -> str:
        session_id = session_data.get("id", 1)
        file_path = self.output_dir / f"scan_report_{session_id}.pdf"

        doc = SimpleDocTemplate(
            str(file_path),
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36
        )

        styles = getSampleStyleSheet()
        
        # Custom Styles
        title_style = ParagraphStyle(
            "ReportTitle",
            parent=styles["Heading1"],
            fontSize=22,
            leading=26,
            textColor=colors.HexColor("#1e293b"),
            spaceAfter=12
        )
        h2_style = ParagraphStyle(
            "SectionHeader",
            parent=styles["Heading2"],
            fontSize=14,
            leading=18,
            textColor=colors.HexColor("#0f172a"),
            spaceBefore=14,
            spaceAfter=8
        )
        body_style = ParagraphStyle(
            "BodyDark",
            parent=styles["Normal"],
            fontSize=10,
            leading=14,
            textColor=colors.HexColor("#334155")
        )

        story = []

        # Header Title
        story.append(Paragraph("API Security & Anomaly Inspection Report", title_style))
        story.append(Spacer(1, 10))

        # Cover Summary Table
        summary_data = [
            [Paragraph("<b>Target Base URL:</b>", body_style), Paragraph(str(session_data.get("target_url", "")), body_style)],
            [Paragraph("<b>Session ID:</b>", body_style), Paragraph(f"#{session_id}", body_style)],
            [Paragraph("<b>Scan Date:</b>", body_style), Paragraph(str(session_data.get("scan_start_time", datetime.utcnow())), body_style)],
            [Paragraph("<b>Overall Risk Score:</b>", body_style), Paragraph(f"{session_data.get('overall_risk_score', 0.0)} / 100", body_style)],
            [Paragraph("<b>Overall Severity:</b>", body_style), Paragraph(str(session_data.get("overall_severity", "Low")), body_style)],
            [Paragraph("<b>Total Endpoints Tested:</b>", body_style), Paragraph(str(session_data.get("total_endpoints_found", 0)), body_style)],
            [Paragraph("<b>Vulnerabilities Found:</b>", body_style), Paragraph(str(session_data.get("total_vulnerabilities_found", 0)), body_style)],
        ]

        summary_table = Table(summary_data, colWidths=[160, 380])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#f8fafc')),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
            ('PADDING', (0,0), (-1,-1), 6),
        ]))
        story.append(summary_table)
        story.append(Spacer(1, 15))

        # Executive Summary Section
        story.append(Paragraph("Executive Summary", h2_style))
        exec_summary_text = (
            f"This inspection report summarizes telemetry security findings for <b>{session_data.get('target_url')}</b>. "
            f"Each endpoint was evaluated by three detection layers: "
            f"Layer 1 (Signature Rules), Layer 2 (Isolation Forest ML Anomaly), and Layer 3 (Response Body Model, ML). "
            f"The Confirmed grading is determined by Layer 1's proof-verified signature results alone; "
            f"the risk score is anchored by Layer 1, with the Layer 2 and Layer 3 models adding a measured corroboration contribution, shown per finding, bounded so that no unproven finding can reach the Critical band. "
            f"Overall risk severity is assessed as <b>{session_data.get('overall_severity')}</b> with a risk score of <b>{session_data.get('overall_risk_score')}/100</b>."
        )
        story.append(Paragraph(exec_summary_text, body_style))
        story.append(Spacer(1, 15))

        # Endpoints & Attacks — canonical grouped view (preferred): ONE
        # section per endpoint, every attack nested with its parameter
        # instances. Replaces Top Risks + the flat appendix when provided.
        if endpoint_groups is not None:
            from xml.sax.saxutils import escape as _xml_escape
            story.append(Paragraph(
                f"Endpoints &amp; Attacks ({len(endpoint_groups)})", h2_style))
            if not endpoint_groups:
                story.append(Paragraph(
                    "No vulnerabilities or anomalies flagged for this session.",
                    body_style))
            for i, g in enumerate(endpoint_groups, 1):
                header = (
                    f"<b>{i}. {_xml_escape(str(g.get('method', '')))} "
                    f"{_xml_escape(str(g.get('path', '')))}</b> "
                    f"— {_xml_escape(str(g.get('severity', '')))} / "
                    f"{_xml_escape(str(g.get('top_risk_group', g.get('top_risk_group', g.get('finding_status', '')))))} "
                    f"(score {round(g.get('score', 0), 1)}, "
                    f"{g.get('attack_count', len(g.get('vulns', [])))} attack(s))")
                story.append(Paragraph(header, body_style))
                for v in g.get("vulns", []):
                    line = (
                        f"&nbsp;&nbsp;• <b>{_xml_escape(str(v.get('attack_type', '')))}</b> "
                        f"[{_xml_escape(str(v.get('severity', '')))} / "
                        f"{_xml_escape(str(v.get('finding_status', '')))}] "
                        f"risk {v.get('risk_score', 0)} "
                        f"(L1 {v.get('signature_score', 0)} · L2 {v.get('ml_score', 0)} · "
                        f"L3 {v.get('lstm_score', 0)})")
                    story.append(Paragraph(line, body_style))
                    for inst in v.get("instances", []):
                        param = inst.get("parameter") or "—"
                        rep = (f", ×{inst['count']} probes"
                               if inst.get("count", 1) > 1 else "")
                        story.append(Paragraph(
                            f"&nbsp;&nbsp;&nbsp;&nbsp;- parameter "
                            f"<b>{_xml_escape(str(param))}</b>: "
                            f"{_xml_escape(str(inst.get('evidence') or ''))}{rep}",
                            body_style))
                    if v.get("recommendation"):
                        story.append(Paragraph(
                            f"&nbsp;&nbsp;&nbsp;&nbsp;<i>Fix: "
                            f"{_xml_escape(str(v.get('recommendation')))}</i>",
                            body_style))
                    # Verification steps (2026-12-06): the same
                    # reproduction block the results page shows,
                    # built from the same templates.
                    from dashboard.verification_steps import verification_for
                    _inst0 = (v.get("instances") or [{}])[0]
                    _tech = verification_for({
                        "attack_type": v.get("attack_type"),
                        "url": v.get("url") or "",
                        "method": v.get("method") or g.get("method") or "GET",
                        "parameter": _inst0.get("parameter") or "",
                        "request_payload": _inst0.get("payload") or "",
                        "evidence": _inst0.get("evidence") or "",
                        "finding_status": v.get("finding_status"),
                    })["technical"]
                    story.append(Paragraph(
                        "&nbsp;&nbsp;&nbsp;&nbsp;<b>Reproduce:</b>",
                        body_style))
                    if _tech["note"]:
                        story.append(Paragraph(
                            f"&nbsp;&nbsp;&nbsp;&nbsp;"
                            f"{_xml_escape(str(_tech['note']))}",
                            body_style))
                    for _n, _step in enumerate(_tech["steps"], 1):
                        story.append(Paragraph(
                            f"&nbsp;&nbsp;&nbsp;&nbsp;{_n}. "
                            f"{_xml_escape(str(_step))}",
                            body_style))
                    story.append(Paragraph(
                        f"&nbsp;&nbsp;&nbsp;&nbsp;<b>Expected:</b> "
                        f"{_xml_escape(str(_tech['expected']))}",
                        body_style))
                    story.append(Paragraph(
                        f"&nbsp;&nbsp;&nbsp;&nbsp;<b>Safe control:</b> "
                        f"{_xml_escape(str(_tech['safe']))}",
                        body_style))
                story.append(Spacer(1, 8))

        # Top Risks (page 1) — grouped, deduplicated, highest score first
        if top_risks and endpoint_groups is None:
            from xml.sax.saxutils import escape as _xml_escape
            story.append(Paragraph("Top Risks", h2_style))
            for i, g in enumerate(top_risks, 1):
                vuln_names = ", ".join(
                    f"{v['attack_type']} ({v['severity']}"
                    + (f", {v['evidence_count']} samples" if v.get("evidence_count", 1) > 1 else "")
                    + ")"
                    for v in g.get("vulns", []))
                fix = g.get("fix_first") or ""
                story.append(Paragraph(
                    f"<b>{i}. {_xml_escape(str(g.get('method', '')))} "
                    f"{_xml_escape(str(g.get('path', '')))}</b> "
                    f"— {_xml_escape(str(g.get('severity', '')))} / "
                    f"{_xml_escape(str(g.get('top_risk_group', g.get('top_risk_group', g.get('finding_status', '')))))} "
                    f"(score {round(g.get('score', 0), 1)})<br/>"
                    f"Vulnerabilities: {_xml_escape(vuln_names)}<br/>"
                    f"<i>Fix first: {_xml_escape(fix)}</i>",
                    body_style))
                story.append(Spacer(1, 8))

        # Findings Detail Table (appendix) — only for legacy callers; the
        # grouped Endpoints & Attacks section above supersedes it.
        if endpoint_groups is None:
            story.append(Paragraph("Appendix: Full Findings Detail", h2_style))

            table_headers = ["Endpoint", "Attack Type", "Severity", "Confidence", "Score", "Recommendation"]
            table_rows = [[Paragraph(f"<b>{h}</b>", body_style) for h in table_headers]]

            for f in findings:
                ep_url = f.get("url") or (f.get("endpoint").url if f.get("endpoint") else "Base URL")
                row = [
                    Paragraph(str(ep_url), body_style),
                    Paragraph(str(f.get("attack_type", "None")), body_style),
                    Paragraph(str(f.get("severity", "Low")), body_style),
                    Paragraph(str(f.get("finding_status", "Informational")), body_style),
                    Paragraph(str(f.get("risk_score", 0.0)), body_style),
                    Paragraph(str(f.get("recommendation", "N/A")), body_style)
                ]
                table_rows.append(row)

            if len(table_rows) == 1:
                table_rows.append([Paragraph("No vulnerabilities or anomalies flagged.", body_style)] + [Paragraph("", body_style)]*5)

            findings_table = Table(table_rows, colWidths=[110, 80, 55, 65, 45, 185])
            findings_table.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#e2e8f0')),
                ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#cbd5e1')),
                ('PADDING', (0,0), (-1,-1), 5),
                ('VALIGN', (0,0), (-1,-1), 'TOP'),
            ]))
            story.append(findings_table)
            story.append(Spacer(1, 15))

        # Methodology Section
        story.append(Paragraph("Detection Methodology", h2_style))
        methodology_text = (
            "1. <b>Layer 1 (Signature Engine):</b> Performs deterministic regex matching on URLs, parameters, headers, and responses. Its proof-verified results alone determine each finding's Confirmed grading and anchor its risk score.<br/>"
            "2. <b>Layer 2 (Machine Learning):</b> Analyzes the defined HTTP telemetry feature schema (17 features) using an Isolation Forest model and a supervised ranker trained on labeled response-differential telemetry. Its points enter the risk score at a measured weight (60% of its points, chosen by grid search on labeled data in December 2026) as corroboration only: they can raise a score but never create one, never decide the Confirmed grade, and never lift an unproven finding into the Critical band.<br/>"
            "3. <b>Layer 3 — Response Body Model (ML):</b> Character n-gram TF-IDF text classification of target response bodies (a lightweight model — it replaced the PyTorch LSTM in December 2026 after matching it on held-out data without the deep-learning runtime's memory cost). Its points enter the risk score at their full measured weight (100% of its points) as corroboration only, under the same limits as Layer 2; together the AI layers also help order unproven (Suspected) findings."
        )
        story.append(Paragraph(methodology_text, body_style))

        # Build PDF Document
        doc.build(story)
        logger.info(f"Generated PDF report at: {file_path}")
        return str(file_path)


if __name__ == "__main__":
    generator = PDFReportGenerator()
    dummy_session = {"id": 99, "target_url": "http://httpbin.org", "overall_risk_score": 47.2, "overall_severity": "Medium", "total_endpoints_found": 1, "total_vulnerabilities_found": 1}
    dummy_findings = [{"url": "http://httpbin.org", "attack_type": "Security_Misconfiguration", "severity": "Medium", "risk_score": 47.2, "recommendation": "Enforce HTTP security headers."}]
    pdf_path = generator.generate(dummy_session, dummy_findings)
    print(f"\n[+] Generated PDF Report: {pdf_path}")
