from __future__ import annotations

import unicodedata

_BIDI_FORMAT = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F}


def validate_person_name(value: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Name cannot be empty.")
    if len(cleaned) > 100:
        raise ValueError("Name is too long.")
    for ch in cleaned:
        if unicodedata.category(ch) == "Cc":
            raise ValueError("Name contains invalid characters.")
        if ord(ch) in _BIDI_FORMAT:
            raise ValueError("Name contains invalid characters.")
    return cleaned
