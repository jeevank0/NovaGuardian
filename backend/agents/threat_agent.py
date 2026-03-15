from __future__ import annotations

from backend.agents.input_agent import InputContext
from backend.services.nova_service import NovaService


class ThreatAgent:
    """Calls Amazon Nova to identify scam intent and initial threat classification."""

    def __init__(self, nova_service: NovaService) -> None:
        self._nova_service = nova_service

    def detect(self, context: InputContext) -> dict:
        return self._nova_service.analyze_scam(
            text=context.cleaned_text,
            input_type=context.input_type,
            metadata=context.metadata,
            image_base64=context.screenshot_base64,
        )
