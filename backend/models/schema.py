from __future__ import annotations

from pydantic import BaseModel, Field


class BaseAnalyzeRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=20000)
    screenshot_base64: str | None = Field(
        default=None,
        description="Optional base64-encoded screenshot image for multimodal analysis.",
    )


class MessageAnalyzeRequest(BaseAnalyzeRequest):
    sender: str | None = None
    platform: str | None = None


class EmailAnalyzeRequest(BaseAnalyzeRequest):
    sender: str | None = None
    subject: str | None = None


class TextAnalyzeRequest(BaseAnalyzeRequest):
    source: str | None = None


class ScamAnalysisResponse(BaseModel):
    scam_type: str
    risk_score: int = Field(..., ge=0, le=100)
    risk_level: str
    signals: list[str]
    explanation: str
    recommended_action: list[str]
    evidence: dict
    input_type: str
