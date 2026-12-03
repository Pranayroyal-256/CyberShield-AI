import csv
import os
import uuid
from datetime import datetime, timezone
from typing import List
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.models.investigation import Investigation, InvestigationRelationship, MITRETechniqueMapping
from app.models.scan import Indicator, IntelligenceSource, Report, Scan


def generate_scan_report(db: Session, user_id: int, scan: Scan, report_format: str) -> Report:
    settings = get_settings()
    os.makedirs(settings.REPORTS_DIR, exist_ok=True)
    fmt = report_format.lower()
    if fmt not in ("pdf", "csv"):
        raise ValueError("Report format must be 'pdf' or 'csv'.")

    filename = f"cybershield_scan_{scan.id}_{uuid.uuid4().hex[:8]}.{fmt}"
    file_path = os.path.abspath(os.path.join(settings.REPORTS_DIR, filename))
    generated_at = datetime.now(timezone.utc).isoformat()

    indicators = db.query(Indicator).filter(Indicator.scan_id == scan.id).all()
    sources = db.query(IntelligenceSource).filter(IntelligenceSource.scan_id == scan.id).all()
    mitre_rows = db.query(MITRETechniqueMapping).filter(MITRETechniqueMapping.scan_id == scan.id).all()

    # Find linked investigation relationships referencing this scan
    scan_node_key = f"{scan.scan_type}:{scan.id}"
    related_edges: List[InvestigationRelationship] = (
        db.query(InvestigationRelationship)
        .join(Investigation, InvestigationRelationship.investigation_id == Investigation.id)
        .filter(
            Investigation.user_id == user_id,
            (InvestigationRelationship.source_node_key == scan_node_key)
            | (InvestigationRelationship.target_node_key == scan_node_key),
        )
        .all()
    )

    etie = scan.result.get("etie", {})
    exp = etie.get("structured_explanation", {})

    if fmt == "csv":
        with open(file_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["CyberShield AI Security Analysis Report"])
            writer.writerow(["Generated UTC", generated_at])
            writer.writerow(["Scan ID", scan.id])
            writer.writerow(["Scan Type", scan.scan_type.upper()])
            writer.writerow(["Input Indicator", scan.input_value])
            writer.writerow(["Heuristic Risk Score (0-100)", scan.risk_score])
            writer.writerow(["Severity", scan.severity.upper()])
            writer.writerow(["ETIE Rule Version", etie.get("rule_version", "ETIE")])
            writer.writerow(["Scan Timestamp UTC", scan.created_at.isoformat()])
            writer.writerow([])
            writer.writerow([
                "Indicator Type", "Indicator Value", "Severity", "Score Contribution",
                "Evidence Quality", "Explanation", "Recommended Action",
            ])
            for ind in indicators:
                writer.writerow([
                    ind.indicator_type,
                    ind.indicator_value,
                    ind.severity,
                    ind.score_contribution,
                    ind.evidence_quality,
                    ind.explanation,
                    ind.recommended_action,
                ])
            writer.writerow([])
            writer.writerow(["Intelligence Provider", "Status", "Verification Status", "Lookup Timestamp UTC"])
            for src in sources:
                writer.writerow([
                    src.provider, src.status, src.verification_status, src.lookup_timestamp.isoformat()
                ])
            writer.writerow([])
            writer.writerow(["MITRE Technique ID", "Technique Name", "Tactic", "Confidence", "Evidence"])
            for m in mitre_rows:
                writer.writerow([m.technique_id, m.technique_name, m.tactic, m.confidence, m.evidence_description])
            writer.writerow([])
            writer.writerow(["Recommended Next Steps"])
            for step in exp.get("recommended_next_steps", []):
                writer.writerow([step])
    else:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

        doc = SimpleDocTemplate(file_path, pagesize=letter, leftMargin=40, rightMargin=40, topMargin=40, bottomMargin=40)
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle("CSTitle", parent=styles["Title"], textColor=colors.HexColor("#0F172A"), fontSize=18)
        h2_style = ParagraphStyle("CSH2", parent=styles["Heading2"], textColor=colors.HexColor("#0284C7"), fontSize=12, spaceBefore=10)
        body = styles["BodyText"]
        body.fontSize = 9.5

        story = [
            Paragraph("CyberShield AI — Threat Intelligence &amp; ETIE Analysis Report", title_style),
            Paragraph("<i>See Threats. Understand Risks. Stay Protected.</i>", body),
            Spacer(1, 10),
        ]

        meta_table = Table(
            [
                ["Scan ID", str(scan.id), "Generated UTC", generated_at],
                ["Scan Type", scan.scan_type.upper(), "Scan UTC", scan.created_at.isoformat()],
                ["Heuristic Risk Score", f"{scan.risk_score}/100 ({scan.severity.upper()})", "Rule Version", etie.get("rule_version", "ETIE")],
            ],
            colWidths=[115, 145, 105, 165],
        )
        meta_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E2E8F0")),
            ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#E2E8F0")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.extend([meta_table, Spacer(1, 8)])
        story.append(Paragraph(f"<b>Target Indicator:</b> {scan.input_value}", body))
        story.append(Paragraph(
            "<i>Note: Risk score is a deterministic heuristic score (0-100), not a statistical probability of compromise.</i>",
            body,
        ))

        story.append(Paragraph("1. Structured ETIE Explanation", h2_style))
        story.append(Paragraph(f"<b>What was detected:</b> {exp.get('what_was_detected', 'N/A')}", body))
        story.append(Paragraph(f"<b>Why it is suspicious:</b> {exp.get('why_it_is_suspicious', 'N/A')}", body))

        story.append(Paragraph("2. Detected Indicators &amp; Score Contributions", h2_style))
        if indicators:
            ind_rows = [["Indicator", "Value", "Sev", "+Pts", "Quality"]]
            for ind in indicators:
                ind_rows.append([
                    ind.indicator_type[:28],
                    ind.indicator_value[:32],
                    ind.severity,
                    f"+{ind.score_contribution}",
                    ind.evidence_quality,
                ])
            ind_table = Table(ind_rows, colWidths=[125, 165, 60, 45, 135])
            ind_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
            ]))
            story.append(ind_table)
        else:
            story.append(Paragraph("No risk indicators recorded.", body))

        story.append(Paragraph("3. Intelligence Sources &amp; Provenance", h2_style))
        if sources:
            src_rows = [["Provider", "Status", "Verification", "Lookup UTC"]]
            for src in sources:
                src_rows.append([src.provider, src.status, src.verification_status, src.lookup_timestamp.isoformat()])
            src_table = Table(src_rows, colWidths=[110, 140, 100, 180])
            src_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
            ]))
            story.append(src_table)

        if mitre_rows:
            story.append(Paragraph("4. Evidence-Supported MITRE ATT&amp;CK Mappings", h2_style))
            for m in mitre_rows:
                story.append(Paragraph(f"• <b>{m.technique_id} ({m.technique_name})</b> [{m.tactic}, confidence: {m.confidence}]: {m.evidence_description}", body))

        if related_edges:
            story.append(Paragraph("5. Investigation Graph Relationships", h2_style))
            for rel in related_edges[:10]:
                story.append(Paragraph(
                    f"• {rel.source_node_label} --[{rel.relationship_type} ({rel.relationship_category})]--> {rel.target_node_label}: {rel.evidence_description}",
                    body,
                ))

        story.append(Paragraph("Recommended Defensive Actions", h2_style))
        for step in exp.get("recommended_next_steps", []):
            story.append(Paragraph(f"• {step}", body))

        doc.build(story)

    report = Report(
        user_id=user_id,
        scan_id=scan.id,
        report_format=fmt,
        report_path=file_path,
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report
