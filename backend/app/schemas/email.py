from pydantic import BaseModel, Field
from typing import Optional


class EmailScanRequest(BaseModel):
    email_content: str = Field(..., min_length=1, max_length=50000)


class EmailScanResponse(BaseModel):
    id: str
    email_content: str
    classification: str
    risk_score: int
    result: Optional[dict] = None
    created_at: str

    class Config:
        from_attributes = True


class EmailScanDetail(BaseModel):
    id: str
    email_content: str
    classification: str
    risk_score: int
    confidence: str
    keywords_found: list[str] = []
    urls_found: list[str] = []
    pattern_matches: list[str] = []
    ai_explanation: Optional[str] = None
    created_at: str

    class Config:
        from_attributes = True
