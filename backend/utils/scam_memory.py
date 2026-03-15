from __future__ import annotations

import json
import re
from difflib import SequenceMatcher
from pathlib import Path

MEMORY_FILE = Path(__file__).resolve().parent / "scam_memory.json"
SIMILARITY_THRESHOLD = 0.75


def _normalize_text(text: str) -> str:
    lowered = (text or "").lower()
    alnum = re.sub(r"[^a-z0-9\s]", " ", lowered)
    return re.sub(r"\s+", " ", alnum).strip()


def _load_memory() -> list[dict]:
    if not MEMORY_FILE.exists():
        return []

    try:
        raw = json.loads(MEMORY_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []

    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    return []


def _save_memory(items: list[dict]) -> None:
    MEMORY_FILE.write_text(
        json.dumps(items, ensure_ascii=True, indent=2),
        encoding="utf-8",
    )


def check_similar_scam(text: str) -> dict:
    normalized = _normalize_text(text)
    if not normalized:
        return {
            "similar_scam_detected": False,
            "previous_occurrences": 0,
        }

    memory_items = _load_memory()
    best_match: dict | None = None
    best_ratio = 0.0

    for item in memory_items:
        stored_text = _normalize_text(str(item.get("text", "")))
        if not stored_text:
            continue

        ratio = SequenceMatcher(None, normalized, stored_text).ratio()
        if ratio > best_ratio:
            best_ratio = ratio
            best_match = item

    if best_match and best_ratio >= SIMILARITY_THRESHOLD:
        count = best_match.get("count", 0)
        if not isinstance(count, int):
            count = 0
        return {
            "similar_scam_detected": True,
            "previous_occurrences": max(0, count),
        }

    return {
        "similar_scam_detected": False,
        "previous_occurrences": 0,
    }


def store_scam_pattern(text: str, scam_type: str) -> None:
    normalized = _normalize_text(text)
    if not normalized:
        return

    memory_items = _load_memory()
    best_index = -1
    best_ratio = 0.0

    for idx, item in enumerate(memory_items):
        stored_text = _normalize_text(str(item.get("text", "")))
        if not stored_text:
            continue

        ratio = SequenceMatcher(None, normalized, stored_text).ratio()
        if ratio > best_ratio:
            best_ratio = ratio
            best_index = idx

    if best_index >= 0 and best_ratio >= SIMILARITY_THRESHOLD:
        current = memory_items[best_index]
        count = current.get("count", 0)
        if not isinstance(count, int):
            count = 0
        current["count"] = count + 1
        current["scam_type"] = scam_type or str(
            current.get("scam_type", "unknown"))
    else:
        memory_items.append({
            "text": normalized,
            "scam_type": scam_type or "unknown",
            "count": 1,
        })

    _save_memory(memory_items)
