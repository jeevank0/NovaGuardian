from __future__ import annotations


class DecisionAgent:
    """Produces final risk score by combining model estimate and evidence density."""

    def decide(self, *, threat_result: dict, evidence_result: dict) -> dict:
        model_score = int(threat_result.get("risk_score", 0))
        signal_count = int(evidence_result.get(
            "evidence", {}).get("signal_count", 0))

        bonus = min(20, signal_count * 4)
        final_score = max(0, min(100, model_score + bonus))

        if final_score >= 80:
            risk_level = "critical"
        elif final_score >= 60:
            risk_level = "high"
        elif final_score >= 35:
            risk_level = "medium"
        else:
            risk_level = "low"

        return {
            "risk_score": final_score,
            "risk_level": risk_level,
        }
