"""Typed error hierarchy and RFC 9457 Problem Details parser for prefect-paymos."""

from __future__ import annotations

import json
import math
import time
from collections.abc import Mapping
from datetime import timezone
from email.utils import parsedate_to_datetime
from typing import Any

MAX_RETRY_DELAY_SECONDS = 30.0
MAX_PARSED_RETRY_AFTER_SECONDS = 86_400.0 * 365  # Monotonic upper bound (1 year) against int-length DoS


class PaymosError(Exception):
    """Base exception for all prefect-paymos errors."""


class PaymosConfigurationError(PaymosError):
    """Raised when credentials, base URL, key scope, or call parameters are invalid."""


class PaymosWebhookVerificationError(PaymosError):
    """Raised when Paymos webhook signature or payload verification fails."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "verification_failed",
        timestamp: int | None = None,
        skew_seconds: int | None = None,
    ) -> None:
        self.reason = reason
        self.timestamp = timestamp
        self.skew_seconds = skew_seconds
        super().__init__(message)


def parse_problem_details(raw_body: str, status: int | None = None) -> dict[str, Any] | None:
    """Parse RFC 9457 / RFC 7807 Paymos Problem Details without mutating nested error codes."""
    if not isinstance(raw_body, str) or not raw_body.strip():
        return None
    try:
        parsed = json.loads(raw_body)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict):
        return None

    parsed_status = parsed.get("status")
    if status is not None and parsed_status is not None:
        if isinstance(parsed_status, bool) or not isinstance(parsed_status, int) or parsed_status != status:
            return None

    has_marker = any(
        isinstance(parsed.get(key), str) for key in ("type", "title", "detail", "code")
    ) or isinstance(parsed.get("errors"), list)
    if not has_marker:
        return None

    raw_errors = parsed.get("errors")
    errors: list[dict[str, Any]] = (
        [dict(item) for item in raw_errors if isinstance(item, dict)] if isinstance(raw_errors, list) else []
    )
    raw_field = parsed.get("field")
    result: dict[str, Any] = {
        "type": str(parsed["type"]) if isinstance(parsed.get("type"), str) else None,
        "title": str(parsed["title"]) if isinstance(parsed.get("title"), str) else None,
        "status": parsed_status if isinstance(parsed_status, int) and not isinstance(parsed_status, bool) else status,
        "detail": str(parsed["detail"]) if isinstance(parsed.get("detail"), str) else None,
        "code": str(parsed["code"]) if isinstance(parsed.get("code"), str) else None,
        "field": str(raw_field) if isinstance(raw_field, str) else None,
        "errors": errors,
    }
    if isinstance(parsed.get("trace_id"), str):
        result["trace_id"] = parsed["trace_id"]
    return result


def parse_retry_after_seconds(
    headers: Mapping[str, str],
    *,
    now: float | None = None,
) -> float | None:
    """Parse HTTP Retry-After header (delta-seconds or HTTP-date) into non-negative seconds.

    Monotonic for all non-negative delta-seconds values and caps extreme values at
    :data:`MAX_PARSED_RETRY_AFTER_SECONDS` without asymmetric digit-length rollovers.
    """
    value: str | None = None
    for key, raw in headers.items():
        if key.lower() == "retry-after":
            value = str(raw).strip()
            break
    if not value:
        return None
    if value.isascii() and value.isdigit():
        significant = value.lstrip("0") or "0"
        if len(significant) > 10:
            return MAX_PARSED_RETRY_AFTER_SECONDS
        try:
            return min(float(int(significant)), MAX_PARSED_RETRY_AFTER_SECONDS)
        except (ValueError, OverflowError):
            return None
    try:
        dt = parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        now_ts = time.time() if now is None else float(now)
        delta = max(0.0, dt.timestamp() - now_ts)
        return min(delta, MAX_PARSED_RETRY_AFTER_SECONDS)
    except (TypeError, ValueError, OverflowError):
        return None


class PaymosApiError(PaymosError):
    """Represents a non-2xx HTTP response returned by the Paymos Merchant API."""

    def __init__(self, status: int, raw_body: str, headers: Mapping[str, str] | None = None) -> None:
        self.status = status
        self.raw_body = raw_body
        self.headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        self.problem = parse_problem_details(raw_body, status=status)

        self.code: str | None = self.problem.get("code") if self.problem else None
        self.field: str | None = self.problem.get("field") if self.problem else None
        self.title: str | None = self.problem.get("title") if self.problem else None
        self.detail: str | None = self.problem.get("detail") if self.problem else None
        self.trace_id: str | None = self.problem.get("trace_id") if self.problem else None
        self.errors: tuple[dict[str, Any], ...] = (
            tuple(self.problem.get("errors", [])) if self.problem else ()
        )

        summary = self.detail or self.title or self.code or f"HTTP {status}"
        message = f"Paymos API {status}"
        if self.code:
            message += f" ({self.code})"
        message += f": {summary}"
        super().__init__(message)

    @property
    def retry_after_seconds(self) -> int | None:
        seconds = parse_retry_after_seconds(self.headers)
        return None if seconds is None else math.ceil(seconds)


class PaymosValidationError(PaymosApiError):
    """HTTP 400 Bad Request returned by the Paymos API."""


class PaymosAuthenticationError(PaymosApiError):
    """HTTP 401 Unauthorized returned by the Paymos API."""


class PaymosPermissionError(PaymosAuthenticationError):
    """HTTP 403 Forbidden (wrong key scope, whitelist required, or merchant state)."""


class PaymosNotFoundError(PaymosApiError):
    """HTTP 404 Not Found returned by the Paymos API."""


class PaymosConflictError(PaymosApiError):
    """HTTP 409 Conflict returned by the Paymos API."""


class PaymosGoneError(PaymosApiError):
    """HTTP 410 Gone returned by the Paymos API."""


class PaymosRateLimitError(PaymosApiError):
    """HTTP 429 Too Many Requests returned by the Paymos API."""


class PaymosServerError(PaymosApiError):
    """HTTP 5xx server error returned by the Paymos API."""


class PaymosUnavailableError(PaymosServerError):
    """HTTP 503 Service Unavailable returned by the Paymos API."""


_STATUS_ERROR_MAP: dict[int, type[PaymosApiError]] = {
    400: PaymosValidationError,
    401: PaymosAuthenticationError,
    403: PaymosPermissionError,
    404: PaymosNotFoundError,
    409: PaymosConflictError,
    410: PaymosGoneError,
    429: PaymosRateLimitError,
    503: PaymosUnavailableError,
}


def build_api_error(
    status: int,
    raw_body: str,
    headers: Mapping[str, str] | None = None,
) -> PaymosApiError:
    """Instantiate the most specific :class:`PaymosApiError` subclass for an HTTP status."""
    error_cls = _STATUS_ERROR_MAP.get(status, PaymosServerError if status >= 500 else PaymosApiError)
    return error_cls(status, raw_body, headers)
