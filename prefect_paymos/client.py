"""Typed httpx client for the Paymos Merchant API (/v1/*).

Supports separate Payment (``pk_*``) and Payout (``rk_*``) HMAC-SHA256 API keys,
strict HTTPS-first base URL validation, canonical request signing, RFC 9457
Problem Details errors, and safe idempotent retries.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx

from ._version import __version__
from .errors import (
    MAX_RETRY_DELAY_SECONDS,
    PaymosConfigurationError,
    PaymosError,
    build_api_error,
    parse_retry_after_seconds,
)
from .signing import (
    PAYMOS_TIMESTAMP_HEADER,
    build_query,
    encode_path_segment,
    sign_request,
    utf16_len,
    validate_api_key,
    validate_api_secret,
    validate_request_path,
)

PAYMOS_DEFAULT_BASE_URL = "https://api.paymos.io"
PAYMOS_USER_AGENT = f"paymos-prefect/{__version__}"
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_RETRIES = 2
DEFAULT_BASE_DELAY_SECONDS = 0.150
MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MiB

# Accepted stablecoins (4). XAUT is gold-backed and listed separately.
PAYMOS_STABLECOINS: tuple[str, ...] = ("USDT", "USDC", "USD1", "DAI")
# Accepted gold-backed asset (1).
PAYMOS_GOLD_BACKED_ASSETS: tuple[str, ...] = ("XAUT",)
# All 5 accepted crypto assets (4 stablecoins + 1 gold-backed asset).
PAYMOS_ACCEPTED_ASSETS: tuple[str, ...] = PAYMOS_STABLECOINS + PAYMOS_GOLD_BACKED_ASSETS

# All 13 mainnet networks supported for deposits.
PAYMOS_DEPOSIT_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "PLASMA",
    "SUI",
)

# All 11 mainnet networks supported for withdrawals (NEAR and SUI are deposit-only).
PAYMOS_WITHDRAWAL_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
)

PAYMOS_INVOICE_STATUSES: tuple[str, ...] = (
    "awaiting_client",
    "awaiting_payment",
    "confirming",
    "underpaid_waiting",
    "paid",
    "paid_over",
    "underpaid",
    "expired",
    "cancelled",
)
PAYMOS_WITHDRAWAL_STATUSES: tuple[str, ...] = (
    "created",
    "pending_review",
    "signed",
    "cancelling",
    "completed",
    "failed",
    "cancelled",
)
PAYMOS_PAYMENT_CHANNEL_STATUSES: tuple[str, ...] = ("active", "blocked", "provisioning")
PAYMOS_REFUND_MODES: tuple[str, ...] = ("full", "overpayment")

_ACCEPTED_ASSET_SET = frozenset(PAYMOS_ACCEPTED_ASSETS)
_INVOICE_SIMULATION_STAGES = frozenset({"paid", "overpaid", "underpay", "cancel", "paid_late"})
_DEPOSIT_SIMULATION_STAGES = frozenset({"confirming", "reorged", "confirmed"})
_REFUND_SIMULATION_STATUSES = frozenset({"completed", "failed", "cancelled"})
_REFUND_MODE_SET = frozenset(PAYMOS_REFUND_MODES)

_CONTROL_OR_C1_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_URL_FORBIDDEN_RAW_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\s\\?#]")
_SCHEME_PREFIX_RE = re.compile(r"^(https?)://", re.IGNORECASE | re.ASCII)
_BRACKETED_AUTHORITY_RE = re.compile(r"^\[([^\[\]]+)\](?::(\d{1,5}))?$", re.ASCII)
_UNBRACKETED_AUTHORITY_RE = re.compile(r"^([^:\[\]]+)(?::(\d{1,5}))?$", re.ASCII)
_CANONICAL_PORT_RE = re.compile(r"^[1-9]\d{0,4}$", re.ASCII)
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.ASCII)
_HEX_IPV4_LABEL_RE = re.compile(r"^0x[0-9a-f]+$", re.ASCII)
_OCTAL_OR_INT_LABEL_RE = re.compile(r"^[0-9]+$", re.ASCII)
_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+$", re.ASCII)

KeyScope = Literal["payment", "payout", "none"]


def validate_base_url(raw_url: str, *, allow_insecure_http: bool = False) -> str:
    """Validate and normalize a Paymos Merchant API ``base_url``.

    Enforces:
    - HTTPS-only by default (``http://`` permitted ONLY when ``allow_insecure_http=True``)
    - Rejects embedded credentials / userinfo (``user:pass@``)
    - Rejects control / CRLF / whitespace characters, query strings, fragments, backslashes
    - Rejects non-root paths (only ``""`` or ``"/"`` is allowed)
    - Validates port bounds (``1..65535``, no leading zeros) and host syntax
    """
    if not isinstance(raw_url, str) or not raw_url:
        raise PaymosConfigurationError("base_url must be a non-empty string.")
    if not raw_url.isascii():
        raise PaymosConfigurationError("base_url must contain only ASCII characters.")
    if raw_url != raw_url.strip():
        raise PaymosConfigurationError("base_url must not have leading or trailing whitespace.")
    if _URL_FORBIDDEN_RAW_RE.search(raw_url):
        raise PaymosConfigurationError(
            "base_url must not contain control characters, whitespace, backslashes, query strings, or fragments."
        )

    scheme_match = _SCHEME_PREFIX_RE.match(raw_url)
    if scheme_match is None:
        raise PaymosConfigurationError(
            "base_url must use the https:// scheme (or http:// only when allow_insecure_http=True)."
        )
    scheme = scheme_match.group(1).lower()
    if scheme == "http" and not allow_insecure_http:
        raise PaymosConfigurationError(
            "base_url must use HTTPS (set allow_insecure_http=True only for local or mock testing)."
        )

    after_scheme = raw_url[len(scheme) + 3 :]
    slash_index = after_scheme.find("/")
    raw_authority = after_scheme if slash_index == -1 else after_scheme[:slash_index]
    raw_path = "" if slash_index == -1 else after_scheme[slash_index:]

    if not raw_authority:
        raise PaymosConfigurationError("base_url must include a host.")
    if "@" in raw_authority:
        raise PaymosConfigurationError("base_url must not contain embedded credentials or userinfo.")
    if raw_path not in ("", "/"):
        raise PaymosConfigurationError(
            "base_url must be a root origin without a path prefix (defaults to https://api.paymos.io)."
        )

    is_bracketed = False
    raw_port: str | None = None
    if raw_authority.startswith("["):
        match = _BRACKETED_AUTHORITY_RE.fullmatch(raw_authority)
        if match is None:
            raise PaymosConfigurationError("base_url has an invalid bracketed IPv6 host or port.")
        raw_host = match.group(1)
        raw_port = match.group(2)
        is_bracketed = True
        if "%" in raw_host:
            raise PaymosConfigurationError("base_url must not contain IPv6 zone identifiers.")
    else:
        if "[" in raw_authority or "]" in raw_authority:
            raise PaymosConfigurationError("base_url contains unbalanced brackets.")
        match = _UNBRACKETED_AUTHORITY_RE.fullmatch(raw_authority)
        if match is None:
            raise PaymosConfigurationError("base_url has an invalid host or port.")
        raw_host = match.group(1)
        raw_port = match.group(2)
        if raw_host.startswith(".") or raw_host.endswith(".") or ".." in raw_host:
            raise PaymosConfigurationError("base_url host is malformed.")

    expected_port: int | None = None
    if raw_port is not None:
        if not _CANONICAL_PORT_RE.fullmatch(raw_port):
            raise PaymosConfigurationError("base_url port must be a canonical integer between 1 and 65535.")
        expected_port = int(raw_port)
        if expected_port < 1 or expected_port > 65535:
            raise PaymosConfigurationError("base_url port must be between 1 and 65535.")

    try:
        parsed = urlsplit(raw_url)
        parsed_port = parsed.port
    except ValueError as exc:
        raise PaymosConfigurationError(f"base_url could not be parsed: {exc}") from exc

    if parsed.username is not None or parsed.password is not None:
        raise PaymosConfigurationError("base_url must not contain embedded credentials or userinfo.")
    if parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise PaymosConfigurationError("base_url must be a root origin without path, query, or fragment.")
    if parsed_port != expected_port:
        raise PaymosConfigurationError("base_url port is invalid.")

    parsed_host = (parsed.hostname or "").lower()
    if not parsed_host or "%" in parsed_host:
        raise PaymosConfigurationError("base_url host is invalid.")

    if is_bracketed:
        try:
            ipaddress.IPv6Address(raw_host)
        except ValueError as exc:
            raise PaymosConfigurationError("base_url contains an invalid IPv6 address.") from exc
        host_repr = f"[{parsed_host}]"
    else:
        try:
            ipv4 = ipaddress.IPv4Address(raw_host)
            if str(ipv4) != raw_host:
                raise PaymosConfigurationError("base_url IPv4 address must be in canonical dotted-decimal form.")
            host_repr = raw_host
        except ValueError:
            dns_host = raw_host.lower()
            if len(dns_host) > 253:
                raise PaymosConfigurationError("base_url hostname exceeds 253 characters.")
            labels = dns_host.split(".")
            if any(not _DNS_LABEL_RE.fullmatch(label) for label in labels):
                raise PaymosConfigurationError("base_url hostname contains invalid characters.")
            # Reject non-canonical IPv4 literals (integer, shorthand dotted, octal, or hex).
            if (
                labels[-1].isdigit()
                or _HEX_IPV4_LABEL_RE.fullmatch(labels[-1]) is not None
                or all(
                    _OCTAL_OR_INT_LABEL_RE.fullmatch(label) is not None
                    or _HEX_IPV4_LABEL_RE.fullmatch(label) is not None
                    for label in labels
                )
            ):
                raise PaymosConfigurationError(
                    "base_url must not use non-canonical numeric, octal, shorthand, or hex IPv4 literals."
                )
            host_repr = dns_host

    default_port = 443 if scheme == "https" else 80
    if parsed_port is not None and parsed_port != default_port:
        return f"{scheme}://{host_repr}:{parsed_port}"
    return f"{scheme}://{host_repr}"


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PaymosConfigurationError(f"Parameter '{field_name}' must be a non-empty string.")
    if "\x00" in value or _CONTROL_OR_C1_RE.search(value):
        raise PaymosConfigurationError(f"Parameter '{field_name}' must not contain control characters.")
    return value.strip()


def _require_path_id(value: Any, field_name: str) -> str:
    clean = _require_non_empty_str(value, field_name)
    if clean in (".", "..") or "/" in clean or "\\" in clean:
        raise PaymosConfigurationError(f"Parameter '{field_name}' is invalid.")
    return clean


def _validate_reason(reason: str) -> str:
    if (
        not isinstance(reason, str)
        or "\x00" in reason
        or not reason.strip()
        or utf16_len(reason) > 500
    ):
        raise PaymosConfigurationError(
            "Cancellation reason must contain 1 to 500 UTF-16 code units without NUL bytes."
        )
    return reason


def _serialize_product(item: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(item, Mapping):
        raise PaymosConfigurationError("Each invoice product item must be a mapping.")
    title = item.get("title")
    if not isinstance(title, str) or "\x00" in title or not title.strip():
        raise PaymosConfigurationError("products[].title must be a non-empty string.")
    quantity = item.get("quantity")
    if isinstance(quantity, bool) or not isinstance(quantity, int) or quantity < 1:
        raise PaymosConfigurationError("products[].quantity must be a positive integer.")
    unit_amount = item.get("unit_amount")
    if not isinstance(unit_amount, str) or not unit_amount.strip():
        raise PaymosConfigurationError("products[].unit_amount must be a decimal string.")
    product: dict[str, Any] = {
        "title": title,
        "quantity": quantity,
        "unit_amount": unit_amount,
    }
    description = item.get("description")
    if description is not None:
        if not isinstance(description, str) or "\x00" in description:
            raise PaymosConfigurationError("products[].description must be a string without NUL bytes.")
        product["description"] = description
    return product


def _normalize_status_param(status: str | Sequence[str] | None) -> list[str] | None:
    if status is None:
        return None
    if isinstance(status, str):
        if not status.strip():
            raise PaymosConfigurationError("Parameter 'status' cannot be empty.")
        return [status.strip()]
    if isinstance(status, Sequence) and not isinstance(status, (bytes, bytearray)):
        if len(status) == 0:
            raise PaymosConfigurationError("Parameter 'status' cannot be empty.")
        items: list[str] = []
        for entry in status:
            if not isinstance(entry, str) or not entry.strip():
                raise PaymosConfigurationError("Each item in 'status' must be a non-empty string.")
            items.append(entry.strip())
        return items
    raise PaymosConfigurationError("Parameter 'status' must be a string or sequence of strings.")


def _compact_filters(**values: Any) -> dict[str, Any]:
    return {key: value for key, value in values.items() if value is not None}


def _is_idempotent_http_method(method: str) -> bool:
    return method in {"GET", "HEAD", "OPTIONS"}


class PaymosClient:
    """Synchronous httpx client for the Paymos Merchant API (``/v1/*``).

    Enforces Paymos's strict key-scope separation:
    - Payment endpoints (invoices, payment channels, channel deposits, refunds)
      require ``payment_api_key`` + ``payment_api_secret`` (``pk_*``).
    - Payout endpoints (balances, withdrawals) require ``payout_api_key`` +
      ``payout_api_secret`` (``rk_*``).

    Use as a context manager (``with creds.get_client() as client:``) or call
    ``client.close()`` explicitly.
    """

    def __init__(
        self,
        *,
        payment_api_key: str | None = None,
        payment_api_secret: str | None = None,
        payout_api_key: str | None = None,
        payout_api_secret: str | None = None,
        base_url: str = PAYMOS_DEFAULT_BASE_URL,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        allow_insecure_http: bool = False,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_delay_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
        transport: httpx.BaseTransport | None = None,
        http_client: httpx.Client | None = None,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        self._payment_api_key = self._validate_optional_key(payment_api_key, "payment_api_key")
        self._payment_api_secret = self._validate_optional_secret(payment_api_secret, "payment_api_secret")
        self._payout_api_key = self._validate_optional_key(payout_api_key, "payout_api_key")
        self._payout_api_secret = self._validate_optional_secret(payout_api_secret, "payout_api_secret")

        self.allow_insecure_http = bool(allow_insecure_http)
        self.base_url = validate_base_url(base_url, allow_insecure_http=self.allow_insecure_http)
        self._base_origin = urlsplit(self.base_url)

        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise PaymosConfigurationError("timeout_seconds must be a positive finite number.")
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0:
            raise PaymosConfigurationError("max_retries must be a non-negative integer.")
        if (
            isinstance(base_delay_seconds, bool)
            or not isinstance(base_delay_seconds, (int, float))
            or not math.isfinite(base_delay_seconds)
            or base_delay_seconds < 0
        ):
            raise PaymosConfigurationError("base_delay_seconds must be a non-negative finite number.")

        self.timeout_seconds = float(timeout_seconds)
        self.max_retries = max_retries
        self.base_delay_seconds = float(base_delay_seconds)
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._sleep: Callable[[float], None] = sleep if sleep is not None else time.sleep

        if http_client is not None:
            self._client = http_client
            self._owns_client = False
        else:
            self._client = httpx.Client(
                timeout=httpx.Timeout(self.timeout_seconds),
                follow_redirects=False,
                transport=transport,
            )
            self._owns_client = True

    @staticmethod
    def _validate_optional_key(value: str | None, field_name: str) -> str | None:
        if value is None:
            return None
        try:
            return validate_api_key(value)
        except ValueError as exc:
            raise PaymosConfigurationError(f"Invalid {field_name}: {exc}") from exc

    @staticmethod
    def _validate_optional_secret(value: str | None, field_name: str) -> str | None:
        if value is None:
            return None
        try:
            return validate_api_secret(value)
        except ValueError as exc:
            raise PaymosConfigurationError(f"Invalid {field_name}: {exc}") from exc

    def __repr__(self) -> str:
        return (
            f"PaymosClient(base_url={self.base_url!r}, "
            f"has_payment_credentials={bool(self._payment_api_key and self._payment_api_secret)}, "
            f"has_payout_credentials={bool(self._payout_api_key and self._payout_api_secret)})"
        )

    def __enter__(self) -> PaymosClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying ``httpx.Client`` if owned by this instance."""
        if self._owns_client:
            self._client.close()

    def _resolve_credentials(self, scope: KeyScope) -> tuple[str, str] | None:
        if scope == "payment":
            if not self._payment_api_key or not self._payment_api_secret:
                raise PaymosConfigurationError(
                    "Payment API credentials (payment_api_key and payment_api_secret) "
                    "are required for this operation."
                )
            return self._payment_api_key, self._payment_api_secret

        if scope == "payout":
            if not self._payout_api_key or not self._payout_api_secret:
                raise PaymosConfigurationError(
                    "Payout API credentials (payout_api_key and payout_api_secret) "
                    "are required for this operation."
                )
            return self._payout_api_key, self._payout_api_secret

        if scope == "none":
            return None

        raise PaymosConfigurationError(f"Unsupported key scope: {scope!r}")

    def request(
        self,
        method: str,
        path: str,
        *,
        scope: KeyScope = "payment",
        query: Mapping[str, Any] | str | None = None,
        payload: Mapping[str, Any] | None = None,
        idempotent: bool = False,
        max_retries: int | None = None,
    ) -> Any:
        """Execute a signed (or optionally anonymous) Paymos Merchant API request.

        Retry policy:
        - Idempotent read methods (``GET``, ``HEAD``, ``OPTIONS``): retry on
          ``httpx.TransportError``, HTTP ``5xx``, and HTTP ``429`` (honoring ``Retry-After``).
        - ``POST`` requests: NEVER retried on transport errors or ``5xx``; retried
          on HTTP ``429`` ONLY when ``idempotent=True`` (explicit idempotency key).
        - HTTP ``3xx`` redirects are never followed so signed credentials never leave
          the validated origin.
        """
        if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
            raise PaymosConfigurationError("HTTP method must be a non-empty ASCII alphabetic token.")
        upper_method = method.upper()

        credentials = self._resolve_credentials(scope)

        try:
            clean_path = validate_request_path(path)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc

        try:
            query_str = build_query(query)
        except (TypeError, ValueError) as exc:
            raise PaymosConfigurationError(str(exc)) from exc

        if payload is None:
            body_bytes: bytes | None = None
        else:
            if not isinstance(payload, Mapping):
                raise PaymosConfigurationError("Request payload must be a JSON object mapping or None.")
            try:
                body_text = json.dumps(
                    payload,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                )
                body_bytes = body_text.encode("utf-8")
            except (TypeError, ValueError, UnicodeEncodeError) as exc:
                raise PaymosConfigurationError(
                    f"Request payload could not be serialized to strict JSON: {exc}"
                ) from exc

        url = f"{self.base_url}{clean_path}{query_str}"
        parsed_target = urlsplit(url)
        if (
            parsed_target.scheme != self._base_origin.scheme
            or parsed_target.netloc != self._base_origin.netloc
        ):
            raise PaymosConfigurationError(
                "Constructed request URL does not match configured base_url origin."
            )

        retries = self.max_retries if max_retries is None else max_retries
        if isinstance(retries, bool) or not isinstance(retries, int) or retries < 0:
            raise PaymosConfigurationError("max_retries must be a non-negative integer.")

        can_retry_transport_and_5xx = _is_idempotent_http_method(upper_method)
        can_retry_429 = _is_idempotent_http_method(upper_method) or (
            upper_method == "POST" and idempotent
        )

        expected_raw_path = f"{clean_path}{query_str}".encode("ascii")
        expected_netloc = self._base_origin.netloc.encode("ascii")

        for attempt in range(retries + 1):
            headers: dict[str, str] = {
                "Accept": "application/json",
                "User-Agent": PAYMOS_USER_AGENT,
            }
            if credentials is not None:
                api_key, api_secret = credentials
                timestamp = int(self._clock())
                try:
                    signed = sign_request(
                        api_key=api_key,
                        api_secret=api_secret,
                        timestamp=timestamp,
                        method=upper_method,
                        path=clean_path,
                        query=query_str,
                        body=body_bytes if body_bytes is not None else b"",
                    )
                except (TypeError, ValueError) as exc:
                    raise PaymosConfigurationError(str(exc)) from exc
                headers["Authorization"] = signed.authorization
                headers[PAYMOS_TIMESTAMP_HEADER] = signed.timestamp

            if body_bytes is not None:
                headers["Content-Type"] = "application/json"

            built = self._client.build_request(
                method=upper_method,
                url=url,
                headers=headers,
                content=body_bytes,
            )
            if (
                built.url.raw_path != expected_raw_path
                or built.url.scheme != self._base_origin.scheme
                or built.url.netloc != expected_netloc
            ):
                raise PaymosConfigurationError(
                    "Constructed HTTP request URL diverged from signed canonical path or base_url origin."
                )

            try:
                response = self._client.send(
                    built,
                    stream=True,
                    follow_redirects=False,
                )
            except httpx.DecodingError as exc:
                raise PaymosError(f"Paymos API response could not be decoded: {exc}") from exc
            except httpx.TransportError as exc:
                if attempt < retries and can_retry_transport_and_5xx:
                    delay = min(self.base_delay_seconds * (2**attempt), MAX_RETRY_DELAY_SECONDS)
                    if delay > 0:
                        self._sleep(delay)
                    continue
                raise PaymosError(f"Paymos request failed: {exc}") from exc

            retry_delay: float | None = None
            raw_bytes: bytes = b""
            try:
                status_code = response.status_code
                response_headers = dict(response.headers.items())
                should_retry = (status_code == 429 and can_retry_429) or (
                    500 <= status_code <= 599 and can_retry_transport_and_5xx
                )
                if attempt < retries and should_retry:
                    retry_after = parse_retry_after_seconds(response_headers, now=self._clock())
                    backoff = self.base_delay_seconds * (2**attempt)
                    retry_delay = min(max(backoff, retry_after or 0.0), MAX_RETRY_DELAY_SECONDS)
                else:
                    content_length_raw = response.headers.get("content-length")
                    if content_length_raw is not None:
                        cl_clean = content_length_raw.strip()
                        if cl_clean.isascii() and cl_clean.isdigit():
                            if len(cl_clean) > 20 or int(cl_clean) > MAX_RESPONSE_BYTES:
                                raise PaymosError(
                                    f"Paymos API response exceeded maximum allowed size of "
                                    f"{MAX_RESPONSE_BYTES} bytes."
                                )

                    buf = bytearray()
                    try:
                        for chunk in response.iter_bytes():
                            if len(buf) + len(chunk) > MAX_RESPONSE_BYTES:
                                raise PaymosError(
                                    f"Paymos API response exceeded maximum allowed size of "
                                    f"{MAX_RESPONSE_BYTES} bytes."
                                )
                            buf.extend(chunk)
                    except httpx.DecodingError as exc:
                        raise PaymosError(f"Paymos API response could not be decoded: {exc}") from exc
                    except httpx.TransportError as exc:
                        if attempt < retries and can_retry_transport_and_5xx:
                            retry_delay = min(
                                self.base_delay_seconds * (2**attempt), MAX_RETRY_DELAY_SECONDS
                            )
                        else:
                            raise PaymosError(f"Paymos request failed: {exc}") from exc
                    else:
                        raw_bytes = bytes(buf)
            finally:
                response.close()

            if retry_delay is not None:
                if retry_delay > 0:
                    self._sleep(retry_delay)
                continue

            raw_text = raw_bytes.decode("utf-8", errors="replace")
            if not (200 <= status_code < 300):
                raise build_api_error(status_code, raw_text, response_headers)

            if not raw_text.strip():
                return {}

            try:
                return json.loads(raw_text)
            except (json.JSONDecodeError, ValueError, RecursionError) as exc:
                raise PaymosError("Paymos API returned invalid JSON.") from exc

        raise AssertionError("unreachable")  # pragma: no cover

    # ── System ────────────────────────────────────────────────────────────────

    def get_time(self) -> dict[str, Any]:
        """Fetch Paymos API server Unix time via unauthenticated ``GET /v1/time``."""
        return self.request("GET", "/v1/time", scope="none")

    # ── Invoices (Payment API key: pk_*) ──────────────────────────────────────

    def create_invoice(
        self,
        *,
        project_id: str,
        amount: str,
        currency: str,
        external_order_id: str,
        network: str | None = None,
        customer_fee_percent: int | None = None,
        client_id: str | None = None,
        products: Sequence[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Create an invoice via ``POST /v1/invoices`` (requires Payment key)."""
        clean_project = _require_non_empty_str(project_id, "project_id")
        clean_amount = _require_non_empty_str(amount, "amount")
        clean_currency = _require_non_empty_str(currency, "currency").upper()
        clean_order_id = _require_non_empty_str(external_order_id, "external_order_id")

        payload: dict[str, Any] = {
            "project_id": clean_project,
            "amount": clean_amount,
            "currency": clean_currency,
            "external_order_id": clean_order_id,
        }
        if network is not None:
            clean_network = _require_non_empty_str(network, "network")
            if clean_currency not in _ACCEPTED_ASSET_SET:
                raise PaymosConfigurationError(
                    "Parameter 'network' cannot be set for fiat-priced invoices; "
                    "omit 'network' when pricing in fiat."
                )
            payload["network"] = clean_network
        if customer_fee_percent is not None:
            if (
                isinstance(customer_fee_percent, bool)
                or not isinstance(customer_fee_percent, int)
                or customer_fee_percent < 0
                or customer_fee_percent > 100
            ):
                raise PaymosConfigurationError(
                    "Parameter 'customer_fee_percent' must be an integer between 0 and 100."
                )
            payload["customer_fee_percent"] = customer_fee_percent
        if client_id is not None:
            payload["client_id"] = _require_non_empty_str(client_id, "client_id")
        if products is not None:
            if isinstance(products, (str, bytes, bytearray)) or not isinstance(products, Sequence):
                raise PaymosConfigurationError("Parameter 'products' must be a sequence of product mappings.")
            if len(products) < 1 or len(products) > 50:
                raise PaymosConfigurationError("Parameter 'products' must contain between 1 and 50 items.")
            payload["products"] = [_serialize_product(item) for item in products]

        return self.request("POST", "/v1/invoices", scope="payment", payload=payload, idempotent=True)

    def get_invoice(self, invoice_id: str) -> dict[str, Any]:
        """Retrieve an invoice via ``GET /v1/invoices/{id}`` (requires Payment key)."""
        clean_id = _require_path_id(invoice_id, "invoice_id")
        return self.request("GET", f"/v1/invoices/{encode_path_segment(clean_id)}", scope="payment")

    def list_invoices(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        status: str | Sequence[str] | None = None,
        external_order_id: str | None = None,
        project_id: str | None = None,
        created_from: int | None = None,
        created_to: int | None = None,
    ) -> dict[str, Any]:
        """List invoices via ``GET /v1/invoices`` (requires Payment key)."""
        filters = _compact_filters(
            limit=limit,
            cursor=cursor,
            status=_normalize_status_param(status),
            external_order_id=external_order_id,
            project_id=project_id,
            created_from=created_from,
            created_to=created_to,
        )
        return self.request("GET", "/v1/invoices", scope="payment", query=filters)

    def cancel_invoice(self, invoice_id: str, reason: str) -> dict[str, Any]:
        """Cancel an invoice via ``POST /v1/invoices/{id}/cancel`` (requires Payment key)."""
        clean_id = _require_path_id(invoice_id, "invoice_id")
        clean_reason = _validate_reason(reason)
        return self.request(
            "POST",
            f"/v1/invoices/{encode_path_segment(clean_id)}/cancel",
            scope="payment",
            payload={"reason": clean_reason},
        )

    def confirm_invoice_payment(self, invoice_id: str, *, currency: str, network: str) -> dict[str, Any]:
        """Lock asset and network for Host-to-Host checkout via ``POST /v1/invoices/{id}/confirm-payment``."""
        clean_id = _require_path_id(invoice_id, "invoice_id")
        clean_currency = _require_non_empty_str(currency, "currency")
        clean_network = _require_non_empty_str(network, "network")
        return self.request(
            "POST",
            f"/v1/invoices/{encode_path_segment(clean_id)}/confirm-payment",
            scope="payment",
            payload={"currency": clean_currency, "network": clean_network},
        )

    def simulate_invoice_payment(self, invoice_id: str, *, stage: str) -> dict[str, Any]:
        """Sandbox only: simulate invoice payment via ``POST /v1/sandbox/invoices/{id}/simulate-payment``."""
        clean_id = _require_path_id(invoice_id, "invoice_id")
        if stage not in _INVOICE_SIMULATION_STAGES:
            raise PaymosConfigurationError(
                "Invalid invoice simulation stage; expected one of: paid, overpaid, underpay, cancel, paid_late."
            )
        return self.request(
            "POST",
            f"/v1/sandbox/invoices/{encode_path_segment(clean_id)}/simulate-payment",
            scope="payment",
            payload={"stage": stage},
        )

    # ── Balances & Withdrawals (Payout API key: rk_*) ─────────────────────────

    def get_balances(self) -> list[dict[str, Any]]:
        """Retrieve unified available merchant balances per asset via ``GET /v1/balances`` (requires Payout key)."""
        return self.request("GET", "/v1/balances", scope="payout")

    def create_withdrawal(
        self,
        *,
        destination_address: str,
        network: str,
        currency: str,
        amount: str,
        external_order_id: str,
    ) -> dict[str, Any]:
        """Create a single-recipient withdrawal via ``POST /v1/withdrawals`` (requires Payout key)."""
        payload = {
            "destination_address": _require_non_empty_str(destination_address, "destination_address"),
            "network": _require_non_empty_str(network, "network"),
            "currency": _require_non_empty_str(currency, "currency"),
            "amount": _require_non_empty_str(amount, "amount"),
            "external_order_id": _require_non_empty_str(external_order_id, "external_order_id"),
        }
        return self.request("POST", "/v1/withdrawals", scope="payout", payload=payload, idempotent=True)

    def get_withdrawal(self, withdrawal_id: str) -> dict[str, Any]:
        """Retrieve a withdrawal via ``GET /v1/withdrawals/{id}`` (requires Payout key)."""
        clean_id = _require_path_id(withdrawal_id, "withdrawal_id")
        return self.request("GET", f"/v1/withdrawals/{encode_path_segment(clean_id)}", scope="payout")

    def list_withdrawals(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        status: str | Sequence[str] | None = None,
        external_order_id: str | None = None,
        created_from: int | None = None,
        created_to: int | None = None,
    ) -> dict[str, Any]:
        """List withdrawals via ``GET /v1/withdrawals`` (requires Payout key)."""
        filters = _compact_filters(
            limit=limit,
            cursor=cursor,
            status=_normalize_status_param(status),
            external_order_id=external_order_id,
            created_from=created_from,
            created_to=created_to,
        )
        return self.request("GET", "/v1/withdrawals", scope="payout", query=filters)

    def cancel_withdrawal(self, withdrawal_id: str, reason: str) -> dict[str, Any]:
        """Cancel a withdrawal via ``POST /v1/withdrawals/{id}/cancel`` (requires Payout key)."""
        clean_id = _require_path_id(withdrawal_id, "withdrawal_id")
        clean_reason = _validate_reason(reason)
        return self.request(
            "POST",
            f"/v1/withdrawals/{encode_path_segment(clean_id)}/cancel",
            scope="payout",
            payload={"reason": clean_reason},
        )

    def simulate_withdrawal_completion(self, withdrawal_id: str) -> dict[str, Any]:
        """Sandbox only: simulate withdrawal completion via ``POST /v1/sandbox/withdrawals/{id}/simulate-completion``."""
        clean_id = _require_path_id(withdrawal_id, "withdrawal_id")
        return self.request(
            "POST",
            f"/v1/sandbox/withdrawals/{encode_path_segment(clean_id)}/simulate-completion",
            scope="payout",
        )

    # ── Payment Channels & Deposits (Payment API key: pk_*) ───────────────────

    def create_payment_channel(self, *, project_id: str, external_id: str) -> dict[str, Any]:
        """Idempotently create or fetch a customer Payment Channel via ``POST /v1/payment-channels``."""
        payload = {
            "project_id": _require_non_empty_str(project_id, "project_id"),
            "external_id": _require_non_empty_str(external_id, "external_id"),
        }
        return self.request("POST", "/v1/payment-channels", scope="payment", payload=payload, idempotent=True)

    def get_payment_channel(self, payment_channel_id: str) -> dict[str, Any]:
        """Retrieve a Payment Channel via ``GET /v1/payment-channels/{id}`` (requires Payment key)."""
        clean_id = _require_path_id(payment_channel_id, "payment_channel_id")
        return self.request("GET", f"/v1/payment-channels/{encode_path_segment(clean_id)}", scope="payment")

    def list_payment_channels(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        status: str | Sequence[str] | None = None,
        external_id: str | None = None,
        project_id: str | None = None,
    ) -> dict[str, Any]:
        """List Payment Channels via ``GET /v1/payment-channels`` (requires Payment key)."""
        filters = _compact_filters(
            limit=limit,
            cursor=cursor,
            status=_normalize_status_param(status),
            external_id=external_id,
            project_id=project_id,
        )
        return self.request("GET", "/v1/payment-channels", scope="payment", query=filters)

    def block_payment_channel(self, payment_channel_id: str) -> dict[str, Any]:
        """Block a Payment Channel via ``POST /v1/payment-channels/{id}/block`` (requires Payment key)."""
        clean_id = _require_path_id(payment_channel_id, "payment_channel_id")
        return self.request(
            "POST",
            f"/v1/payment-channels/{encode_path_segment(clean_id)}/block",
            scope="payment",
            idempotent=True,
        )

    def unblock_payment_channel(self, payment_channel_id: str) -> dict[str, Any]:
        """Unblock a Payment Channel via ``POST /v1/payment-channels/{id}/unblock`` (requires Payment key)."""
        clean_id = _require_path_id(payment_channel_id, "payment_channel_id")
        return self.request(
            "POST",
            f"/v1/payment-channels/{encode_path_segment(clean_id)}/unblock",
            scope="payment",
            idempotent=True,
        )

    def simulate_payment_channel_deposit(
        self,
        payment_channel_id: str,
        *,
        amount: str,
        currency: str,
        network: str,
        stage: str | None = None,
    ) -> dict[str, Any]:
        """Sandbox only: simulate a channel deposit via ``POST /v1/sandbox/payment-channels/{id}/simulate-deposit``."""
        clean_id = _require_path_id(payment_channel_id, "payment_channel_id")
        if stage is not None and stage not in _DEPOSIT_SIMULATION_STAGES:
            raise PaymosConfigurationError(
                "Invalid deposit simulation stage; expected one of: confirming, reorged, confirmed."
            )
        payload: dict[str, Any] = {
            "amount": _require_non_empty_str(amount, "amount"),
            "currency": _require_non_empty_str(currency, "currency"),
            "network": _require_non_empty_str(network, "network"),
        }
        if stage is not None:
            payload["stage"] = stage
        return self.request(
            "POST",
            f"/v1/sandbox/payment-channels/{encode_path_segment(clean_id)}/simulate-deposit",
            scope="payment",
            payload=payload,
        )

    def get_payment_channel_deposit(self, deposit_id: str) -> dict[str, Any]:
        """Retrieve a Payment Channel deposit via ``GET /v1/payment-channel-deposits/{id}``."""
        clean_id = _require_path_id(deposit_id, "deposit_id")
        return self.request(
            "GET",
            f"/v1/payment-channel-deposits/{encode_path_segment(clean_id)}",
            scope="payment",
        )

    def list_payment_channel_deposits(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        project_id: str | None = None,
        payment_channel_id: str | None = None,
        confirmed_from: int | None = None,
    ) -> dict[str, Any]:
        """Read one page of the confirmed Payment Channel deposit feed via ``GET /v1/payment-channel-deposits``.

        The deposit feed is a continuous 24h-cursor stream that always returns
        ``next_cursor`` (even on an empty page). Persist ``next_cursor`` between
        scheduled Prefect flow runs and pass it on the next poll.
        """
        filters = _compact_filters(
            limit=limit,
            cursor=cursor,
            project_id=project_id,
            payment_channel_id=payment_channel_id,
            confirmed_from=confirmed_from,
        )
        return self.request("GET", "/v1/payment-channel-deposits", scope="payment", query=filters)

    read_payment_channel_deposits = list_payment_channel_deposits

    # ── Refunds (Payment API key: pk_*) ───────────────────────────────────────

    def create_refund(
        self,
        *,
        invoice_id: str,
        mode: str,
        external_order_id: str,
    ) -> dict[str, Any]:
        """Create a server-calculated invoice refund via ``POST /v1/refunds`` (requires Payment key).

        ``mode`` must be ``"full"`` or ``"overpayment"``. Paymos calculates the refund
        amount, asset, network, and first-sender destination address server-side.
        """
        if mode not in _REFUND_MODE_SET:
            raise PaymosConfigurationError("Parameter 'mode' must be 'full' or 'overpayment'.")
        payload = {
            "invoice_id": _require_non_empty_str(invoice_id, "invoice_id"),
            "mode": mode,
            "external_order_id": _require_non_empty_str(external_order_id, "external_order_id"),
        }
        return self.request("POST", "/v1/refunds", scope="payment", payload=payload, idempotent=True)

    def get_refund(self, refund_id: str) -> dict[str, Any]:
        """Retrieve a refund via ``GET /v1/refunds/{id}`` (requires Payment key)."""
        clean_id = _require_path_id(refund_id, "refund_id")
        return self.request("GET", f"/v1/refunds/{encode_path_segment(clean_id)}", scope="payment")

    def list_refunds(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        invoice_id: str | None = None,
        status: str | Sequence[str] | None = None,
        created_from: str | None = None,
        created_to: str | None = None,
    ) -> dict[str, Any]:
        """List refunds via ``GET /v1/refunds`` (requires Payment key).

        ``created_from`` and ``created_to`` use RFC 3339 timestamps (e.g. ``2026-10-01T00:00:00Z``).
        """
        filters = _compact_filters(
            limit=limit,
            cursor=cursor,
            invoice_id=invoice_id,
            status=_normalize_status_param(status),
            created_from=created_from,
            created_to=created_to,
        )
        return self.request("GET", "/v1/refunds", scope="payment", query=filters)

    def simulate_refund(self, refund_id: str, *, status: str) -> dict[str, Any]:
        """Sandbox only: simulate terminal refund status via ``POST /v1/sandbox/refunds/{id}/simulate``."""
        clean_id = _require_path_id(refund_id, "refund_id")
        if status not in _REFUND_SIMULATION_STATUSES:
            raise PaymosConfigurationError(
                "Invalid refund simulation status; expected one of: completed, failed, cancelled."
            )
        return self.request(
            "POST",
            f"/v1/sandbox/refunds/{encode_path_segment(clean_id)}/simulate",
            scope="payment",
            payload={"status": status},
        )
