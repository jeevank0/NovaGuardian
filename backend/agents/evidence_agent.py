from __future__ import annotations

from backend.agents.input_agent import InputContext
from backend.utils.preprocessing import detect_suspicious_patterns


class EvidenceAgent:
    """Builds supporting evidence from Nova output and local pattern heuristics."""

    def extract(self, *, context: InputContext, threat_result: dict) -> dict:
        model_signals = threat_result.get("signals", [])
        heuristic_signals = detect_suspicious_patterns(
            context.cleaned_text, context.urls)

        merged_signals = sorted(set(model_signals + heuristic_signals))
        evidence = {
            "matched_urls": context.urls,
            "metadata": context.metadata,
            "signal_count": len(merged_signals),
            "input_type": context.input_type,
        }

        return {
            "signals": merged_signals,
            "evidence": evidence,
        }
