from pydantic import BaseModel, Field, HttpUrl
from typing import Optional


class URLScanRequest(BaseModel):
    url: str = Field(..., min_length=5, max_length=2048)


class URLScanResponse(BaseModel):
    id: str
    url: str
    risk_score: int
    risk_level: str
    result: Optional[dict] = None
    created_at: str

    class Config:
        from_attributes = True


class URLScanDetail(BaseModel):
    id: str
    url: str
    risk_score: int
    risk_level: str
    status: str
    reasons: list[str] = []
    features: Optional[dict] = None
    virustotal: Optional[dict] = None
    safe_browsing: Optional[dict] = None
    whois: Optional[dict] = None
    ai_analysis: Optional[dict] = None
    shortener_info: Optional[dict] = None
    created_at: str

    class Config:
        from_attributes = True
