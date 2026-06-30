from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session
from sqlalchemy import or_
from typing import List, Optional
from app.core.database import get_db
from app.models.user import URLScan
from app.models.activity_log import log_activity
from app.middleware.auth import get_current_user
from app.schemas.url import URLScanRequest, URLScanResponse, URLScanDetail
from app.services.risk_engine import calculate_url_risk

router = APIRouter(prefix="/api/scan/url", tags=["URL Scanner"])


@router.post("", response_model=URLScanDetail, status_code=status.HTTP_201_CREATED)
async def scan_url(
    request: URLScanRequest,
    req: Request,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    url = request.url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    result = await calculate_url_risk(url)

    scan = URLScan(
        user_id=current_user.id,
        url=url,
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        result=result,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    log_activity(
        db, current_user.id, "scan_url",
        detail=f"Scanned {url} -> {result['risk_level']} (score: {result['risk_score']})",
        ip_address=req.client.host if req.client else None,
    )

    return URLScanDetail(
        id=str(scan.id),
        url=scan.url,
        risk_score=scan.risk_score,
        risk_level=scan.risk_level,
        status=result["status"],
        reasons=result["reasons"],
        features=result.get("features"),
        virustotal=result.get("virustotal"),
        safe_browsing=result.get("safe_browsing"),
        whois=result.get("whois"),
        ai_analysis=result.get("ai_analysis"),
        shortener_info=result.get("shortener_info"),
        created_at=scan.created_at.isoformat(),
    )


@router.get("/history", response_model=List[URLScanResponse])
def get_url_history(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
    skip: int = 0,
    limit: int = 50,
    search: Optional[str] = None,
    risk_level: Optional[str] = None,
):
    query = db.query(URLScan).filter(URLScan.user_id == current_user.id)

    if search:
        query = query.filter(URLScan.url.ilike(f"%{search}%"))

    if risk_level:
        query = query.filter(URLScan.risk_level == risk_level.upper())

    scans = query.order_by(URLScan.created_at.desc()).offset(skip).limit(limit).all()

    return [
        URLScanResponse(
            id=str(s.id),
            url=s.url,
            risk_score=s.risk_score,
            risk_level=s.risk_level,
            result=s.result,
            created_at=s.created_at.isoformat(),
        )
        for s in scans
    ]


@router.get("/{scan_id}", response_model=URLScanDetail)
def get_url_scan(
    scan_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = db.query(URLScan).filter(URLScan.id == scan_id, URLScan.user_id == current_user.id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    result = scan.result or {}
    return URLScanDetail(
        id=str(scan.id),
        url=scan.url,
        risk_score=scan.risk_score,
        risk_level=scan.risk_level,
        status=result.get("status", scan.risk_level),
        reasons=result.get("reasons", []),
        features=result.get("features"),
        virustotal=result.get("virustotal"),
        safe_browsing=result.get("safe_browsing"),
        whois=result.get("whois"),
        created_at=scan.created_at.isoformat(),
    )
