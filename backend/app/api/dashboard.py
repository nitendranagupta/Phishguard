from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func
from datetime import datetime, timedelta, timezone
from app.core.database import get_db
from app.models.user import URLScan, EmailScan
from app.middleware.auth import get_current_user

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/stats")
def get_dashboard_stats(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user_id = current_user.id
    is_admin = current_user.role == "admin"

    url_query = db.query(URLScan)
    email_query = db.query(EmailScan)

    if not is_admin:
        url_query = url_query.filter(URLScan.user_id == user_id)
        email_query = email_query.filter(EmailScan.user_id == user_id)

    total_url_scans = url_query.count()
    total_email_scans = email_query.count()

    safe_urls = url_query.filter(URLScan.risk_level == "SAFE").count()
    suspicious_urls = url_query.filter(URLScan.risk_level == "SUSPICIOUS").count()
    phishing_urls = url_query.filter(URLScan.risk_level == "PHISHING").count()

    safe_emails = email_query.filter(EmailScan.classification == "SAFE").count()
    suspicious_emails = email_query.filter(EmailScan.classification == "SUSPICIOUS").count()
    phishing_emails = email_query.filter(EmailScan.classification == "PHISHING").count()

    now = datetime.now(timezone.utc)
    daily_scans = []
    for i in range(7):
        day_start = now - timedelta(days=i + 1)
        day_end = now - timedelta(days=i)

        day_url = url_query.filter(
            URLScan.created_at >= day_start, URLScan.created_at < day_end
        ).count()
        day_email = email_query.filter(
            EmailScan.created_at >= day_start, EmailScan.created_at < day_end
        ).count()
        daily_scans.append({
            "date": day_start.strftime("%Y-%m-%d"),
            "url_scans": day_url,
            "email_scans": day_email,
            "total": day_url + day_email,
        })

    return {
        "total_scans": total_url_scans + total_email_scans,
        "url_stats": {
            "total": total_url_scans,
            "safe": safe_urls,
            "suspicious": suspicious_urls,
            "phishing": phishing_urls,
        },
        "email_stats": {
            "total": total_email_scans,
            "safe": safe_emails,
            "suspicious": suspicious_emails,
            "phishing": phishing_emails,
        },
        "daily_scans": daily_scans[::-1],
        "threat_distribution": {
            "safe": safe_urls + safe_emails,
            "suspicious": suspicious_urls + suspicious_emails,
            "phishing": phishing_urls + phishing_emails,
        },
    }
