from __future__ import annotations

from dataclasses import dataclass

from backend.utils.preprocessing import clean_text, extract_urls, extract_words, truncate_text


@dataclass
class InputContext:
    input_type: str
    original_text: str
    cleaned_text: str
    metadata: dict
    screenshot_base64: str | None
    urls: list[str]
    token_estimate: int


class InputAgent:
    """Normalizes raw user data into a consistent context for downstream agents."""

    def process(
        self,
        *,
        content: str,
        input_type: str,
        metadata: dict,
        screenshot_base64: str | None,
    ) -> InputContext:
        cleaned = truncate_text(clean_text(content), max_chars=12000)
        words = extract_words(cleaned)
        return InputContext(
            input_type=input_type,
            original_text=content,
            cleaned_text=cleaned,
            metadata={k: v for k, v in metadata.items() if v},
            screenshot_base64=screenshot_base64,
            urls=extract_urls(cleaned),
            token_estimate=max(1, len(words)),
        )
