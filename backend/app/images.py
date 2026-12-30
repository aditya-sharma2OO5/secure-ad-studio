"""Product image validation and metadata-stripping re-encoding (S-5, A-14)."""

from __future__ import annotations

import hashlib
import io
from dataclasses import dataclass

from PIL import Image, UnidentifiedImageError

ALLOWED_MAGIC_TYPES: tuple[tuple[bytes, str, str], ...] = (
    (b"\x89PNG\r\n\x1a\n", "image/png", "png"),
    (b"\xff\xd8\xff", "image/jpeg", "jpg"),
)

MAX_IMAGE_PIXELS = 25_000_000
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS


class InvalidImageError(ValueError):
    """Raised when an uploaded file fails format, SVG, size, or decode validation."""


@dataclass(frozen=True)
class SanitizedImage:
    data: bytes
    content_type: str
    extension: str
    sha256_hex: str


def _detect_magic_format(raw: bytes) -> tuple[str, str]:
    stripped = raw.lstrip()[:256].lower()
    if stripped.startswith(b"<svg") or stripped.startswith(b"<?xml") or b"<svg" in stripped:
        raise InvalidImageError("SVG uploads are rejected")
    for prefix, mime, ext in ALLOWED_MAGIC_TYPES:
        if raw.startswith(prefix):
            return mime, ext
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "image/webp", "webp"
    raise InvalidImageError("Unsupported file type; allowed formats are PNG, JPEG, and WebP")


def validate_and_reencode_image(raw: bytes, max_bytes: int) -> SanitizedImage:
    if not raw:
        raise InvalidImageError("Uploaded file is empty")
    if len(raw) > max_bytes:
        raise InvalidImageError("Uploaded file exceeds size limit")

    mime, ext = _detect_magic_format(raw)
    try:
        with Image.open(io.BytesIO(raw)) as img:
            img.load()
            detected_format = img.format
            expected_map = {"png": "PNG", "jpg": "JPEG", "webp": "WEBP"}
            if detected_format != expected_map[ext]:
                raise InvalidImageError("File header does not match decoded image format")
            out = io.BytesIO()
            if ext == "jpg":
                clean = img.convert("RGB")
                clean.save(out, format="JPEG", quality=90, optimize=True)
            elif ext == "png":
                mode = "RGBA" if img.mode in {"RGBA", "LA"} else "RGB"
                clean = img.convert(mode)
                clean.save(out, format="PNG", optimize=True)
            else:
                mode = "RGBA" if img.mode in {"RGBA", "LA"} else "RGB"
                clean = img.convert(mode)
                clean.save(out, format="WEBP", quality=90)
    except InvalidImageError:
        raise
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError, ValueError) as exc:
        raise InvalidImageError("Uploaded file could not be decoded safely as an image") from exc

    encoded = out.getvalue()
    if len(encoded) > max_bytes:
        raise InvalidImageError("Re-encoded image exceeds size limit")
    digest = hashlib.sha256(encoded).hexdigest()
    return SanitizedImage(data=encoded, content_type=mime, extension=ext, sha256_hex=digest)
