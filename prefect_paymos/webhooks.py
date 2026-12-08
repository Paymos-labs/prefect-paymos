"""Fail-closed, constant-time Paymos webhook signature verification.

Verifies ``X-Webhook-Signature: t={unix_seconds},v1={hex_hmac_sha256}`` headers
over exact raw payload bytes with support for dual-``v1=`` secret rotation and
replay-window enforcement.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass
from typing import Any

from .errors import PaymosWebhookVerificationError

PAYMOS_WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature"
DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300
MIN_WEBHOOK_TOLERANCE_SECONDS = 0
MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400
MAX_UNIX_TIMESTAMP = 999_999_999_999

_CONTROL_OR_C1_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
# Strictly positive Unix timestamp (1..12 ASCII digits, no leading zeros).
_POSITIVE_UNIX_TS_RE = re.compile(r"^[1-9][0-9]{0,11}$", re.ASCII)
_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$", re.ASCII)


@dataclass(frozen=True)
class ParsedWebhookHeader:
    """Parsed Paymos ``X-Webhook-Signature`` header."""

    timestamp: int
    signatures: tuple[str, ...]


@dataclass(frozen=True)
class WebhookVerificationResult:
    """Structured fail-closed webhook verification result."""

    valid: bool
    reason: str | None = None
    message: str = ""
    timestamp: int | None = None
    matched_index: int | None = None
    signature_count: int = 0
    skew_seconds: int | None = None


def _to_required_webhook_bytes(payload: bytes | bytearray | memoryview | str) -> bytes | None:
    if isinstance(payload, (bytes, bytearray, memoryview)):
        return bytes(payload)
    if isinstance(payload, str):
        try:
            return payload.encode("utf-8")
        except UnicodeEncodeError:
            return None
    return None


def parse_webhook_signature_header(header: str | None) -> ParsedWebhookHeader | None:
    """Strictly parse a Paymos ``X-Webhook-Signature`` header (``t={ts},v1={hex}``).

    Supports dual-``v1=`` secret rotation and fails closed (returning ``None``) on:
    - missing, empty, or control-character-containing headers
    - empty comma segments or segments missing ``=``
    - duplicate, zero, negative, non-ASCII, oversized, or leading-zero ``t=`` values
    - any ``v1=`` entry that is not exactly 64 hexadecimal characters
    - missing ``t=`` or missing ``v1=``
    """
    if not isinstance(header, str) or not header.strip() or _CONTROL_OR_C1_RE.search(header):
        return None

    timestamp: int | None = None
    timestamp_count = 0
    signatures: list[str] = []

    for raw_part in header.split(","):
        part = raw_part.strip()
        if not part:
            return None
        key, sep, value = part.partition("=")
        if not sep:
            return None
        key = key.strip()
        value = value.strip()
        if not key or not value:
            return None

        if key == "t":
            timestamp_count += 1
            if timestamp_count > 1:
                return None
            if not _POSITIVE_UNIX_TS_RE.fullmatch(value):
                return None
            try:
                parsed_ts = int(value)
            except ValueError:
                return None
            if parsed_ts < 1 or parsed_ts > MAX_UNIX_TIMESTAMP:
                return None
            timestamp = parsed_ts
        elif key == "v1":
            if not _HEX_64_RE.fullmatch(value):
                return None
            signatures.append(value)

    if timestamp is None or timestamp_count != 1 or not signatures:
        return None

    return ParsedWebhookHeader(timestamp=timestamp, signatures=tuple(signatures))


def sign_webhook_payload(
    secret: str,
    timestamp: int,
    payload: bytes | bytearray | memoryview | str,
) -> str:
    """Compute lowercase hex HMAC-SHA256 webhook signature over ``{timestamp}.{payload}``."""
    if not isinstance(secret, str) or not secret.strip() or _CONTROL_OR_C1_RE.search(secret):
        raise ValueError("Webhook secret must be a non-empty string without control characters.")
    try:
        secret_bytes = secret.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("Webhook secret must be valid UTF-8.") from exc
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, int)
        or timestamp < 1
        or timestamp > MAX_UNIX_TIMESTAMP
    ):
        raise ValueError(
            f"Webhook timestamp must be a positive Unix timestamp between 1 and {MAX_UNIX_TIMESTAMP}."
        )
    if payload is None or not isinstance(payload, (bytes, bytearray, memoryview, str)):
        raise TypeError("payload must be bytes, bytearray, memoryview, or str.")
    raw_bytes = _to_required_webhook_bytes(payload)
    if raw_bytes is None:
        raise ValueError("payload string must be valid UTF-8.")

    signed_input = f"{timestamp}.".encode("ascii") + raw_bytes
    return hmac.new(secret_bytes, signed_input, hashlib.sha256).hexdigest()


def build_webhook_signature_header(
    secret: str,
    timestamp: int,
    payload: bytes | bytearray | memoryview | str,
    *,
    secondary_secret: str | None = None,
) -> str:
    """Build a Paymos ``X-Webhook-Signature`` header (with optional dual-``v1=`` rotation)."""
    primary = sign_webhook_payload(secret, timestamp, payload)
    parts = [f"t={timestamp}", f"v1={primary}"]
    if secondary_secret is not None and secondary_secret.strip():
        secondary = sign_webhook_payload(secondary_secret, timestamp, payload)
        parts.append(f"v1={secondary}")
    return ",".join(parts)


def verify_webhook_signature_detailed(
    payload: bytes | bytearray | memoryview | str,
    signature_header: str | None,
    secret: str | None,
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now: int | None = None,
) -> WebhookVerificationResult:
    """Verify a Paymos ``X-Webhook-Signature`` header fail-closed over exact raw body bytes.

    Never decodes ``payload`` bytes before computing HMAC-SHA256.
    Never exposes the signing secret or expected signature in result messages.
    """
    if not isinstance(secret, str) or not secret.strip() or _CONTROL_OR_C1_RE.search(secret):
        return WebhookVerificationResult(
            valid=False,
            reason="empty_secret",
            message="Webhook signing secret is not configured or contains disallowed control characters.",
        )
    try:
        secret_bytes = secret.encode("utf-8")
    except UnicodeEncodeError:
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_secret",
            message="Webhook signing secret is invalid.",
        )

    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or tolerance_seconds < MIN_WEBHOOK_TOLERANCE_SECONDS
        or tolerance_seconds > MAX_WEBHOOK_TOLERANCE_SECONDS
    ):
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_tolerance",
            message=(
                f"Webhook tolerance must be an integer between "
                f"{MIN_WEBHOOK_TOLERANCE_SECONDS} and {MAX_WEBHOOK_TOLERANCE_SECONDS} seconds."
            ),
        )

    if now is None:
        current = int(time.time())
    else:
        if (
            isinstance(now, bool)
            or not isinstance(now, int)
            or now < 1
            or now > MAX_UNIX_TIMESTAMP
        ):
            return WebhookVerificationResult(
                valid=False,
                reason="invalid_timestamp",
                message="Reference Unix timestamp must be a positive integer.",
            )
        current = now

    raw_bytes = _to_required_webhook_bytes(payload)
    if raw_bytes is None:
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_body",
            message="Webhook payload must be bytes or a valid UTF-8 string.",
        )

    if signature_header is None or (isinstance(signature_header, str) and not signature_header.strip()):
        return WebhookVerificationResult(
            valid=False,
            reason="missing_signature",
            message=f"Missing {PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.",
        )

    parsed = parse_webhook_signature_header(signature_header)
    if parsed is None:
        return WebhookVerificationResult(
            valid=False,
            reason="malformed_header",
            message=f"Malformed {PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.",
        )

    skew = abs(current - parsed.timestamp)
    if skew > tolerance_seconds:
        return WebhookVerificationResult(
            valid=False,
            reason="timestamp_skew",
            message="Webhook timestamp is outside the allowed replay window.",
            timestamp=parsed.timestamp,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    signed_input = f"{parsed.timestamp}.".encode("ascii") + raw_bytes
    expected_digest = hmac.new(secret_bytes, signed_input, hashlib.sha256).digest()

    matched_index: int | None = None
    for idx, candidate_hex in enumerate(parsed.signatures):
        try:
            candidate_bytes = bytes.fromhex(candidate_hex)
        except ValueError:
            continue
        if len(candidate_bytes) == len(expected_digest) and hmac.compare_digest(
            candidate_bytes, expected_digest
        ):
            if matched_index is None:
                matched_index = idx

    if matched_index is not None:
        return WebhookVerificationResult(
            valid=True,
            timestamp=parsed.timestamp,
            matched_index=matched_index,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    return WebhookVerificationResult(
        valid=False,
        reason="signature_mismatch",
        message="Webhook signature does not match payload.",
        timestamp=parsed.timestamp,
        signature_count=len(parsed.signatures),
        skew_seconds=skew,
    )


def verify_webhook_signature(
    payload: bytes | bytearray | memoryview | str,
    signature_header: str | None,
    secret: str | None,
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now: int | None = None,
) -> bool:
    """Return ``True`` iff the Paymos ``X-Webhook-Signature`` header is valid.

    Always fails closed (returns ``False``) on missing/empty/invalid secret,
    invalid tolerance or reference clock, missing/malformed header, non-positive
    timestamp, replay skew, invalid payload, or constant-time HMAC mismatch.
    Supports dual-``v1=`` secret rotation.
    """
    return verify_webhook_signature_detailed(
        payload,
        signature_header,
        secret,
        tolerance_seconds=tolerance_seconds,
        now=now,
    ).valid


def assert_valid_webhook_signature(
    payload: bytes | bytearray | memoryview | str,
    signature_header: str | None,
    secret: str | None,
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now: int | None = None,
) -> WebhookVerificationResult:
    """Verify a Paymos webhook signature or raise :class:`PaymosWebhookVerificationError`."""
    result = verify_webhook_signature_detailed(
        payload,
        signature_header,
        secret,
        tolerance_seconds=tolerance_seconds,
        now=now,
    )
    if not result.valid:
        raise PaymosWebhookVerificationError(
            result.message,
            reason=result.reason or "verification_failed",
            timestamp=result.timestamp,
            skew_seconds=result.skew_seconds,
        )
    return result


def _validate_envelope(value: dict[str, Any]) -> None:
    if not isinstance(value.get("event_id"), str) or not value["event_id"].strip():
        raise PaymosWebhookVerificationError(
            "Webhook event_id must be a non-empty string.",
            reason="invalid_payload",
        )
    if not isinstance(value.get("event_type"), str) or not value["event_type"].strip():
        raise PaymosWebhookVerificationError(
            "Webhook event_type must be a non-empty string.",
            reason="invalid_payload",
        )
    version = value.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise PaymosWebhookVerificationError(
            "Webhook version must be a positive integer.",
            reason="invalid_payload",
        )
    occurred_at = value.get("occurred_at")
    if isinstance(occurred_at, bool) or not isinstance(occurred_at, int) or occurred_at < 0:
        raise PaymosWebhookVerificationError(
            "Webhook occurred_at must be a non-negative Unix timestamp.",
            reason="invalid_payload",
        )
    if not isinstance(value.get("data"), dict):
        raise PaymosWebhookVerificationError(
            "Webhook data must be a JSON object.",
            reason="invalid_payload",
        )


def construct_webhook_event(
    payload: bytes | bytearray | memoryview | str,
    signature_header: str | None,
    secret: str | None,
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now: int | None = None,
) -> dict[str, Any]:
    """Verify signature and decode a validated Paymos webhook event JSON envelope."""
    assert_valid_webhook_signature(
        payload,
        signature_header,
        secret,
        tolerance_seconds=tolerance_seconds,
        now=now,
    )
    if isinstance(payload, (bytes, bytearray, memoryview)):
        try:
            text = bytes(payload).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise PaymosWebhookVerificationError(
                "Webhook payload must be valid UTF-8 JSON.",
                reason="invalid_payload",
            ) from exc
    elif isinstance(payload, str):
        text = payload
    else:
        raise PaymosWebhookVerificationError(
            "Webhook payload must be bytes or str.",
            reason="invalid_body",
        )

    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise PaymosWebhookVerificationError(
            "Webhook payload must be valid JSON.",
            reason="invalid_payload",
        ) from exc

    if not isinstance(parsed, dict):
        raise PaymosWebhookVerificationError(
            "Webhook payload must be a JSON object.",
            reason="invalid_payload",
        )
    _validate_envelope(parsed)
    return parsed
