from __future__ import annotations

from io import BytesIO

import pytesseract
from PIL import Image, UnidentifiedImageError


def extract_text_from_image(image_bytes: bytes) -> str:
    """Extract text content from raw image bytes using Tesseract OCR."""
    if not image_bytes:
        return ""

    try:
        with Image.open(BytesIO(image_bytes)) as image:
            text = pytesseract.image_to_string(image)
    except (UnidentifiedImageError, OSError, ValueError):
        return ""

    return text.strip()
