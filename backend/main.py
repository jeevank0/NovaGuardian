from __future__ import annotations

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from backend.agents.decision_agent import DecisionAgent
from backend.agents.evidence_agent import EvidenceAgent
from backend.agents.input_agent import InputAgent
from backend.agents.response_agent import ResponseAgent
from backend.agents.threat_agent import ThreatAgent
from backend.models.schema import (
    EmailAnalyzeRequest,
    MessageAnalyzeRequest,
    ScamAnalysisResponse,
    TextAnalyzeRequest,
)
from backend.services.nova_service import NovaService
from backend.utils.ocr_utils import extract_text_from_image


app = FastAPI(
    title="NovaGuardian API",
    description="Autonomous AI scam detection powered by Amazon Nova on AWS Bedrock.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

nova_service = NovaService()
input_agent = InputAgent()
threat_agent = ThreatAgent(nova_service=nova_service)
evidence_agent = EvidenceAgent()
decision_agent = DecisionAgent()
response_agent = ResponseAgent()


def _run_agent_pipeline(
    *,
    content: str,
    input_type: str,
    metadata: dict | None = None,
    screenshot_base64: str | None = None,
) -> ScamAnalysisResponse:
    context = input_agent.process(
        content=content,
        input_type=input_type,
        metadata=metadata or {},
        screenshot_base64=screenshot_base64,
    )
    threat = threat_agent.detect(context)
    evidence = evidence_agent.extract(context=context, threat_result=threat)
    decision = decision_agent.decide(
        threat_result=threat, evidence_result=evidence)
    return response_agent.generate(
        context=context,
        threat_result=threat,
        evidence_result=evidence,
        decision_result=decision,
    )


@app.get("/health")
def health_check() -> dict:
    return {"status": "ok", "service": "NovaGuardian API"}


@app.post("/analyze-message", response_model=ScamAnalysisResponse)
def analyze_message(payload: MessageAnalyzeRequest) -> ScamAnalysisResponse:
    metadata = {
        "platform": payload.platform,
        "sender": payload.sender,
    }
    return _run_agent_pipeline(
        content=payload.content,
        input_type="message",
        metadata=metadata,
        screenshot_base64=payload.screenshot_base64,
    )


@app.post("/analyze-email", response_model=ScamAnalysisResponse)
def analyze_email(payload: EmailAnalyzeRequest) -> ScamAnalysisResponse:
    metadata = {
        "subject": payload.subject,
        "sender": payload.sender,
    }
    return _run_agent_pipeline(
        content=payload.content,
        input_type="email",
        metadata=metadata,
        screenshot_base64=payload.screenshot_base64,
    )


@app.post("/analyze-text", response_model=ScamAnalysisResponse)
def analyze_text(payload: TextAnalyzeRequest) -> ScamAnalysisResponse:
    return _run_agent_pipeline(
        content=payload.content,
        input_type="text",
        metadata={},
        screenshot_base64=payload.screenshot_base64,
    )


@app.post("/analyze-image")
async def analyze_image(file: UploadFile = File(...)) -> dict:
    image_bytes = await file.read()
    extracted_text = extract_text_from_image(image_bytes)

    if not extracted_text.strip():
        raise HTTPException(
            status_code=400,
            detail="Unable to extract text from uploaded image.",
        )

    return nova_service.analyze_scam(
        text=extracted_text,
        input_type="image",
        metadata={"filename": file.filename or "uploaded-image"},
        image_base64=None,
    )
