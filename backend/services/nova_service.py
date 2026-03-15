from __future__ import annotations

import base64
import json
import os
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from backend.utils.scam_memory import check_similar_scam, store_scam_pattern
from backend.utils.preprocessing import detect_suspicious_patterns


SYSTEM_PROMPT = (
    "You are NovaGuardian, an expert cybersecurity analyst."
    "Your task is to determine whether a message is a scam or legitimate."
    "If the message is normal communication with no clear scam indicators, classify it as 'legitimate'."
    "Only classify as phishing, impersonation, investment, job_fraud, tech_support, romance, extortion, or fake_invoice when strong evidence exists."
    "Return STRICT JSON only with these keys:"
    "scam_type (phishing, impersonation, investment, job_fraud, tech_support, romance, extortion, fake_invoice, legitimate),"
    "risk_score (0-100),"
    "signals (string[]),"
    "explanation (string),"
    "recommended_action (string[])."
)


class NovaService:
    def __init__(self) -> None:
        self.model_id = os.getenv("NOVA_MODEL_ID", "amazon.nova-lite-v1:0")
        region = os.getenv("AWS_REGION", "us-east-1")
        self._runtime = boto3.client("bedrock-runtime", region_name=region)

    def analyze_scam(
        self,
        *,
        text: str,
        input_type: str,
        metadata: dict[str, Any],
        image_base64: str | None,
    ) -> dict[str, Any]:
        user_prompt = self._build_user_prompt(
            text=text, input_type=input_type, metadata=metadata)

        try:
            content: list[dict[str, Any]] = [{"text": user_prompt}]
            if image_base64:
                image_part = self._build_image_part(image_base64)
                if image_part:
                    content.append(image_part)

            print("✅ Calling Amazon Nova model:", self.model_id)
            response = self._runtime.converse(
                modelId=self.model_id,
                system=[{"text": SYSTEM_PROMPT}],
                messages=[{"role": "user", "content": content}],
                inferenceConfig={
                    "maxTokens": 700,
                    "temperature": 0.2,
                    "topP": 0.9,
                },
            )
            raw_output = self._extract_output_text(response)
            parsed = self._parse_model_json(raw_output)
            return self._normalize_result(parsed, text)
        except (ClientError, BotoCoreError, ValueError, json.JSONDecodeError, KeyError, TypeError):
            return self._fallback_analysis(text)

    def _build_user_prompt(self, *, text: str, input_type: str, metadata: dict[str, Any]) -> str:
        return (
            "Input type: "
            f"{input_type}\n"
            f"Metadata: {json.dumps(metadata, ensure_ascii=True)}\n"
            "Content to analyze:\n"
            f"{text}\n\n"
            "Classify likely scam type from: phishing, impersonation, investment, "
            "job_fraud, tech_support, romance, extortion, fake_invoice, unknown."
        )

    def _build_image_part(self, image_base64: str) -> dict[str, Any] | None:
        try:
            image_bytes = base64.b64decode(image_base64, validate=True)
            return {
                "image": {
                    "format": "png",
                    "source": {"bytes": image_bytes},
                }
            }
        except (ValueError, TypeError):
            return None

    def _extract_output_text(self, response: dict[str, Any]) -> str:
        parts = response["output"]["message"]["content"]
        text_chunks = [p.get("text", "") for p in parts if "text" in p]
        if not text_chunks:
            raise ValueError("No text response from model")
        return "\n".join(text_chunks).strip()

    def _parse_model_json(self, raw_output: str) -> dict[str, Any]:
        cleaned = raw_output.strip()
        if cleaned.startswith("```"):
            cleaned = cleaned.strip("`")
            cleaned = cleaned.replace("json", "", 1).strip()

        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start == -1 or end == -1:
            raise ValueError("Model did not return JSON")

        json_payload = cleaned[start: end + 1]
        return json.loads(json_payload)

    def _normalize_result(self, model_result: dict[str, Any], source_text: str) -> dict[str, Any]:
        signals = model_result.get("signals")
        if not isinstance(signals, list):
            signals = []

        actions = model_result.get("recommended_action")
        if not isinstance(actions, list):
            actions = [
                "Do not click links or open attachments.",
                "Verify the sender from official contact channels.",
                "Report and block the sender.",
            ]

        risk_score = model_result.get("risk_score", 0)
        if isinstance(risk_score, str) and risk_score.isdigit():
            risk_score = int(risk_score)
        if not isinstance(risk_score, int):
            risk_score = 0

        if model_result.get("scam_type") == "legitimate":
            risk_score = min(risk_score, 10)
        risk_score = max(0, min(100, risk_score))
        confidence = min(100, risk_score + 10)
        scam_type = str(model_result.get("scam_type", "unknown"))

        fallback_signals = detect_suspicious_patterns(source_text)
        if model_result.get("scam_type") == "legitimate":
            merged_signals = signals
        else:
            merged_signals = sorted(set(signals + fallback_signals))

        scam_intelligence = self._build_scam_intelligence(
            scam_type=scam_type,
            risk_score=risk_score,
            signals=merged_signals,
        )
        pattern_match = self._build_pattern_match(
            source_text=source_text,
            scam_type=scam_type,
        )

        return {
            "model_used": self.model_id,
            "scam_type": scam_type,
            "risk_score": risk_score,
            "confidence": confidence,
            "signals": merged_signals,
            "explanation": str(
                model_result.get(
                    "explanation",
                    "Potential scam indicators were detected in this content.",
                )
            ),
            "recommended_action": [str(item) for item in actions],
            "agent_pipeline": [
                "Input Agent",
                "Threat Detection Agent",
                "Evidence Analysis Agent",
                "Decision Agent",
                "Response Agent",
            ],
            "scam_intelligence": scam_intelligence,
            "pattern_match": pattern_match,
        }

    def _risk_to_threat_level(self, risk_score: int) -> str:
        if risk_score <= 20:
            return "SAFE"
        if risk_score <= 50:
            return "MEDIUM"
        if risk_score <= 80:
            return "HIGH"
        return "CRITICAL"

    def _build_scam_intelligence(self, *, scam_type: str, risk_score: int, signals: list[str]) -> dict[str, str]:
        target_by_type = {
            "phishing": "bank_credentials",
            "fake_invoice": "payment",
            "investment": "payment",
            "impersonation": "personal_data",
            "job_fraud": "personal_data",
            "tech_support": "bank_credentials",
            "romance": "payment",
            "extortion": "payment",
            "legitimate": "unknown",
            "unknown": "unknown",
        }

        normalized_signals = {str(item).lower() for item in signals}
        attack_method = "unknown"
        if "financial_bait" in normalized_signals:
            attack_method = "reward_bait"
        elif "urgent_language" in normalized_signals:
            attack_method = "urgency"
        elif "clickable_link" in normalized_signals:
            attack_method = "malicious_link"
        elif scam_type == "impersonation" or "impersonation" in normalized_signals:
            attack_method = "impersonation"

        return {
            "target": target_by_type.get(scam_type, "unknown"),
            "attack_method": attack_method,
            "threat_level": self._risk_to_threat_level(risk_score),
        }

    def _build_pattern_match(self, *, source_text: str, scam_type: str) -> dict[str, Any]:
        if scam_type in {"legitimate", "unknown"}:
            return {
                "similar_scam_detected": False,
                "previous_occurrences": 0,
            }

        match = check_similar_scam(source_text)
        store_scam_pattern(source_text, scam_type)
        return {
            "similar_scam_detected": bool(match.get("similar_scam_detected", False)),
            "previous_occurrences": int(match.get("previous_occurrences", 0)),
        }

    def _fallback_analysis(self, text: str) -> dict[str, Any]:
        print("⚠️ Using fallback scam detection (Nova not used)")
        signals = detect_suspicious_patterns(text)
        base_score = min(100, 20 + len(signals) * 14)

        scam_type = "unknown"
        lowered = text.lower()
        if "password" in lowered or "verify" in lowered or "login" in lowered:
            scam_type = "phishing"
        elif "investment" in lowered or "guaranteed return" in lowered:
            scam_type = "investment"
        elif "invoice" in lowered or "payment due" in lowered:
            scam_type = "fake_invoice"

        risk_score = base_score
        scam_intelligence = self._build_scam_intelligence(
            scam_type=scam_type,
            risk_score=risk_score,
            signals=signals,
        )
        pattern_match = self._build_pattern_match(
            source_text=text,
            scam_type=scam_type,
        )

        return {
            "model_used": "fallback-local-heuristics",
            "scam_type": scam_type,
            "risk_score": risk_score,
            "confidence": min(100, risk_score + 10),
            "signals": signals,
            "explanation": (
                "Automated fallback analysis detected suspicious scam patterns. "
                "Configure AWS credentials and Amazon Nova model access for richer reasoning."
            ),
            "recommended_action": [
                "Do not click links or share sensitive information.",
                "Contact the organization using official channels.",
                "Report and block the sender.",
            ],
            "agent_pipeline": [
                "Input Agent",
                "Threat Detection Agent",
                "Evidence Analysis Agent",
                "Decision Agent",
                "Response Agent",
            ],
            "scam_intelligence": scam_intelligence,
            "pattern_match": pattern_match,
        }
