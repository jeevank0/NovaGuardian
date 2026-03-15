from __future__ import annotations

from backend.agents.input_agent import InputContext
from backend.models.schema import ScamAnalysisResponse


DEFAULT_SAFE_ACTIONS = [
    "Do not click links or download attachments.",
    "Do not share passwords, OTPs, or banking details.",
    "Verify the sender through an official channel.",
    "Block and report the message to the platform/provider.",
]


class ResponseAgent:
    """Creates user-facing explanation and recommendation payload."""

    def generate(
        self,
        *,
        context: InputContext,
        threat_result: dict,
        evidence_result: dict,
        decision_result: dict,
    ) -> ScamAnalysisResponse:
        explanation = threat_result.get(
            "explanation",
            "The content includes suspicious indicators commonly used in scams.",
        )
        actions = threat_result.get(
            "recommended_action") or DEFAULT_SAFE_ACTIONS

        return ScamAnalysisResponse(
            scam_type=threat_result.get("scam_type", "unknown"),
            risk_score=decision_result["risk_score"],
            risk_level=decision_result["risk_level"],
            signals=evidence_result["signals"],
            explanation=explanation,
            recommended_action=actions,
            evidence=evidence_result["evidence"],
            input_type=context.input_type,
        )
