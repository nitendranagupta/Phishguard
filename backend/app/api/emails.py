from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session
from typing import List, Optional
from app.core.database import get_db
from app.models.user import EmailScan
from app.models.activity_log import log_activity
from app.middleware.auth import get_current_user
from app.schemas.email import EmailScanRequest, EmailScanResponse, EmailScanDetail
from app.services.risk_engine import calculate_email_risk
from app.services.gemini import analyze_email_with_ai

router = APIRouter(prefix="/api/scan/email", tags=["Email Scanner"])


@router.post("", response_model=EmailScanDetail, status_code=status.HTTP_201_CREATED)
async def scan_email(
    request: EmailScanRequest,
    req: Request,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    email_content = request.email_content.strip()

    risk_result = calculate_email_risk(email_content)
    ai_result = await analyze_email_with_ai(email_content)

    final_classification = risk_result["classification"]
    if ai_result.get("available"):
        ai_class = ai_result.get("classification", "UNKNOWN")
        if ai_class in ("PHISHING", "SUSPICIOUS", "SAFE"):
            final_classification = ai_class if ai_class != "UNKNOWN" else final_classification

    confidence = "N/A"
    if ai_result.get("available"):
        confidence = ai_result.get("confidence", "N/A")

    combined_result = {
        **risk_result,
        "ai_classification": ai_result.get("classification"),
        "ai_confidence": ai_result.get("confidence"),
        "ai_explanation": ai_result.get("explanation"),
        "ai_available": ai_result.get("available", False),
    }

    scan = EmailScan(
        user_id=current_user.id,
        email_content=email_content,
        classification=final_classification,
        risk_score=combined_result["risk_score"],
        result=combined_result,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    log_activity(
        db, current_user.id, "scan_email",
        detail=f"Email scanned -> {final_classification} (score: {combined_result['risk_score']})",
        ip_address=req.client.host if req.client else None,
    )

    return EmailScanDetail(
        id=str(scan.id),
        email_content=email_content,
        classification=final_classification,
        risk_score=combined_result["risk_score"],
        confidence=confidence,
        keywords_found=combined_result.get("keywords_found", []),
        urls_found=combined_result.get("urls_found", []),
        pattern_matches=combined_result.get("pattern_matches", []),
        ai_explanation=ai_result.get("explanation"),
        created_at=scan.created_at.isoformat(),
    )


@router.get("/history", response_model=List[EmailScanResponse])
def get_email_history(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
    skip: int = 0,
    limit: int = 50,
    search: Optional[str] = None,
    classification: Optional[str] = None,
):
    query = db.query(EmailScan).filter(EmailScan.user_id == current_user.id)

    if search:
        query = query.filter(EmailScan.email_content.ilike(f"%{search}%"))

    if classification:
        query = query.filter(EmailScan.classification == classification.upper())

    scans = query.order_by(EmailScan.created_at.desc()).offset(skip).limit(limit).all()

    return [
        EmailScanResponse(
            id=str(s.id),
            email_content=s.email_content[:200] + "..." if len(s.email_content) > 200 else s.email_content,
            classification=s.classification,
            risk_score=s.risk_score,
            result=s.result,
            created_at=s.created_at.isoformat(),
        )
        for s in scans
    ]
