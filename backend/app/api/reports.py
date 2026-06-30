import io
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from typing import List
from app.core.database import get_db
from app.models.user import Report, URLScan, EmailScan
from app.middleware.auth import get_current_user

router = APIRouter(prefix="/api/reports", tags=["Reports"])


@router.post("/generate")
def generate_report(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    url_scans = (
        db.query(URLScan)
        .filter(URLScan.user_id == current_user.id)
        .order_by(URLScan.created_at.desc())
        .limit(50)
        .all()
    )
    email_scans = (
        db.query(EmailScan)
        .filter(EmailScan.user_id == current_user.id)
        .order_by(EmailScan.created_at.desc())
        .limit(50)
        .all()
    )

    url_data = [
        {
            "url": s.url,
            "risk_score": s.risk_score,
            "risk_level": s.risk_level,
            "date": s.created_at.isoformat(),
        }
        for s in url_scans
    ]

    email_data = [
        {
            "content": s.email_content[:100],
            "classification": s.classification,
            "risk_score": s.risk_score,
            "date": s.created_at.isoformat(),
        }
        for s in email_scans
    ]

    report_data = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "user": current_user.name,
        "email": current_user.email,
        "summary": {
            "total_url_scans": len(url_scans),
            "total_email_scans": len(email_scans),
            "safe_urls": sum(1 for s in url_scans if s.risk_level == "SAFE"),
            "suspicious_urls": sum(1 for s in url_scans if s.risk_level == "SUSPICIOUS"),
            "phishing_urls": sum(1 for s in url_scans if s.risk_level == "PHISHING"),
            "safe_emails": sum(1 for s in email_scans if s.classification == "SAFE"),
            "suspicious_emails": sum(1 for s in email_scans if s.classification == "SUSPICIOUS"),
            "phishing_emails": sum(1 for s in email_scans if s.classification == "PHISHING"),
        },
        "url_scans": url_data,
        "email_scans": email_data,
    }

    report = Report(
        user_id=current_user.id,
        report_type="scan_summary",
        report_data=report_data,
    )
    db.add(report)
    db.commit()

    return {"id": str(report.id), "report": report_data}


@router.get("")
def get_reports(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
    skip: int = 0,
    limit: int = 20,
):
    reports = (
        db.query(Report)
        .filter(Report.user_id == current_user.id)
        .order_by(Report.created_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )
    return [
        {
            "id": str(r.id),
            "report_type": r.report_type,
            "report_data": r.report_data,
            "created_at": r.created_at.isoformat(),
        }
        for r in reports
    ]


@router.get("/{report_id}/pdf")
def download_report_pdf(
    report_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.units import inch

    report = db.query(Report).filter(Report.id == report_id, Report.user_id == current_user.id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")

    data = report.report_data
    summary = data.get("summary", {})

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, topMargin=0.5 * inch, bottomMargin=0.5 * inch)
    styles = getSampleStyleSheet()
    elements = []

    title_style = ParagraphStyle("Title2", parent=styles["Title"], fontSize=20, spaceAfter=6)
    elements.append(Paragraph("PhishGuard Threat Report", title_style))
    elements.append(Paragraph(f"Generated: {data.get('generated_at', 'N/A')}", styles["Normal"]))
    elements.append(Paragraph(f"User: {data.get('user', 'N/A')} ({data.get('email', 'N/A')})", styles["Normal"]))
    elements.append(Spacer(1, 20))

    elements.append(Paragraph("Summary", styles["Heading2"]))
    summary_data = [
        ["Metric", "Count"],
        ["Total URL Scans", str(summary.get("total_url_scans", 0))],
        ["Total Email Scans", str(summary.get("total_email_scans", 0))],
        ["Safe URLs", str(summary.get("safe_urls", 0))],
        ["Suspicious URLs", str(summary.get("suspicious_urls", 0))],
        ["Phishing URLs", str(summary.get("phishing_urls", 0))],
        ["Safe Emails", str(summary.get("safe_emails", 0))],
        ["Suspicious Emails", str(summary.get("suspicious_emails", 0))],
        ["Phishing Emails", str(summary.get("phishing_emails", 0))],
    ]
    t = Table(summary_data, colWidths=[3 * inch, 2 * inch])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e40af")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#f8fafc"), colors.HexColor("#e2e8f0")]),
    ]))
    elements.append(t)
    elements.append(Spacer(1, 20))

    url_scans = data.get("url_scans", [])
    if url_scans:
        elements.append(Paragraph("URL Scan Results", styles["Heading2"]))
        url_rows = [["URL", "Risk Level", "Score", "Date"]]
        for s in url_scans[:20]:
            url_rows.append([
                s.get("url", "")[:50],
                s.get("risk_level", "N/A"),
                str(s.get("risk_score", 0)),
                s.get("date", "")[:10],
            ])
        ut = Table(url_rows, colWidths=[2.8 * inch, 1.2 * inch, 0.8 * inch, 1.2 * inch])
        ut.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e40af")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
        ]))
        elements.append(ut)
        elements.append(Spacer(1, 20))

    email_scans = data.get("email_scans", [])
    if email_scans:
        elements.append(Paragraph("Email Scan Results", styles["Heading2"]))
        email_rows = [["Content Preview", "Classification", "Score", "Date"]]
        for s in email_scans[:20]:
            email_rows.append([
                s.get("content", "")[:40],
                s.get("classification", "N/A"),
                str(s.get("risk_score", 0)),
                s.get("date", "")[:10],
            ])
        et = Table(email_rows, colWidths=[2.5 * inch, 1.2 * inch, 0.8 * inch, 1.5 * inch])
        et.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#7c3aed")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
        ]))
        elements.append(et)

    doc.build(elements)
    buffer.seek(0)

    return StreamingResponse(
        buffer,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=phishguard-report-{report_id[:8]}.pdf"},
    )
