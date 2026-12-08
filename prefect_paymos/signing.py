"""Canonical Paymos Merchant API HMAC-SHA256 request signing.

Implements the exact Paymos wire protocol specified by the Merchant API OpenAPI
specification and SDK conformance contract:

- ``Authorization: HMAC-SHA256 {api_key}:{base64_signature}``
- ``X-Request-Timestamp: {unix_seconds}``
- Canonical string-to-sign:
  ``"{timestamp}\\n{UPPERCASE_METHOD}\\n{path}\\n{query}\\n{body_hash}"``
- ``body_hash`` is the lowercase hex SHA-256 of the exact body bytes, or the
  empty string ``""`` when the request has no body (never ``sha256("")``).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, unquote

PAYMOS_TIMESTAMP_HEADER = "X-Request-Timestamp"
PAYMOS_AUTHORIZATION_SCHEME = "HMAC-SHA256"
MAX_UNIX_TIMESTAMP = 999_999_999_999

# Printable ASCII (0x21..0x7E) excluding space (0x20) and colon (0x3A).
_VALID_API_KEY_RE = re.compile(r"^[!-9;-~]+$", re.ASCII)
_CONTROL_OR_C1_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_INVALID_PATH_RE = re.compile(r'[\x00-\x1f\x7f\s?#\\"<>{}|^`]')
_INVALID_QUERY_RE = re.compile(r"[\x00-\x1f\x7f\s#]")
_BAD_PERCENT_ESCAPE_RE = re.compile(r"%(?![0-9A-Fa-f]{2})", re.ASCII)
_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+$", re.ASCII)
_POSITIVE_UNIX_TS_RE = re.compile(r"^[1-9][0-9]{0,11}$", re.ASCII)


@dataclass(frozen=True)
class SignedRequest:
    """Result of canonical Paymos HMAC-SHA256 request signing."""

    timestamp: str
    body_hash: str
    string_to_sign: str
    signature: str
    authorization: str
    headers: Mapping[str, str]


def utf16_len(value: str) -> int:
    """Return the exact UTF-16 code unit length of ``value``."""
    if not isinstance(value, str):
        raise TypeError("Expected a string for UTF-16 code unit measurement.")
    return sum(2 if ord(ch) > 0xFFFF else 1 for ch in value)


def _to_optional_request_bytes(body: bytes | bytearray | memoryview | str | None) -> bytes:
    if body is None:
        return b""
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        try:
            return body.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("Request body string must be valid UTF-8.") from exc
    raise TypeError("Request body must be bytes, bytearray, memoryview, str, or None.")


def sha256_hex(body: bytes | bytearray | memoryview | str | None = None) -> str:
    """Return lowercase hex SHA-256 of exact body bytes, or ``""`` when empty.

    Paymos canonical request signing defines ``body_hash`` as the empty string
    for empty request bodies (never ``sha256("")``).
    """
    raw = _to_optional_request_bytes(body)
    if len(raw) == 0:
        return ""
    return hashlib.sha256(raw).hexdigest()


def encode_path_segment(value: str) -> str:
    """RFC 3986 percent-encode a single URI path segment."""
    if not isinstance(value, str):
        raise TypeError("Path segment must be a string.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("Path segment must be valid UTF-8.") from exc
    return quote(value, safe="-._~")


def build_query(params: Mapping[str, Any] | str | None) -> str:
    """Build a canonical Paymos query string with RFC 3986 encoding.

    Sorts parameter names and repeated values lexicographically and includes a
    leading ``?`` whenever at least one parameter is present. Preserves literal
    ``+`` characters in string queries as ``%2B`` per RFC 3986.
    """
    if params is None or params == "" or params == "?":
        return ""

    if isinstance(params, str):
        if not params.isascii() or _INVALID_QUERY_RE.search(params):
            raise ValueError(
                "Query string must be ASCII and must not contain '#', whitespace, or control characters."
            )
        raw_query = params[1:] if params.startswith("?") else params
        if not raw_query:
            return ""
        if "?" in raw_query:
            raise ValueError("Query string must not contain multiple '?' characters.")
        grouped: dict[str, list[str]] = {}
        for pair in raw_query.split("&"):
            if not pair:
                raise ValueError("Query string must not contain empty parameter segments.")
            if "=" not in pair:
                raise ValueError("Each query parameter must be formatted as key=value.")
            raw_key, raw_value = pair.split("=", 1)
            if not raw_key or not raw_value:
                raise ValueError("Query parameters must have non-empty keys and values.")
            if _BAD_PERCENT_ESCAPE_RE.search(raw_key) or _BAD_PERCENT_ESCAPE_RE.search(raw_value):
                raise ValueError("Query string contains malformed percent-encoding.")
            try:
                decoded_key = unquote(raw_key, errors="strict")
                decoded_value = unquote(raw_value, errors="strict")
            except UnicodeDecodeError as exc:
                raise ValueError("Query string contains invalid UTF-8 percent-encoding.") from exc
            if (
                not decoded_key
                or not decoded_value
                or _CONTROL_OR_C1_RE.search(decoded_key)
                or _CONTROL_OR_C1_RE.search(decoded_value)
            ):
                raise ValueError("Query parameters must not contain empty values or control characters.")
            grouped.setdefault(decoded_key, []).append(decoded_value)
        parts: list[str] = []
        for key in sorted(grouped):
            encoded_key = quote(key, safe="-._~")
            for value in sorted(grouped[key]):
                parts.append(f"{encoded_key}={quote(value, safe='-._~')}")
        return "?" + "&".join(parts) if parts else ""

    if not isinstance(params, Mapping):
        raise TypeError("Query parameters must be a mapping, string, or None.")

    parts = []
    for key in sorted(params):
        if not isinstance(key, str) or not key or _CONTROL_OR_C1_RE.search(key):
            raise ValueError("Query parameter keys must be non-empty strings without control characters.")
        try:
            key.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("Query parameter keys must be valid UTF-8.") from exc
        raw = params[key]
        if raw is None:
            continue
        if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes, bytearray)):
            if len(raw) == 0:
                raise ValueError(f"Paymos query filter cannot be empty: {key}")
            str_values: list[str] = []
            for item in raw:
                if isinstance(item, bool) or not isinstance(item, (str, int)) or str(item) == "":
                    raise ValueError(f"Invalid Paymos query filter value for: {key}")
                item_str = str(item)
                if _CONTROL_OR_C1_RE.search(item_str):
                    raise ValueError(f"Query filter value contains control characters: {key}")
                try:
                    item_str.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise ValueError(f"Query filter value must be valid UTF-8: {key}") from exc
                str_values.append(item_str)
            values = sorted(str_values)
        else:
            if isinstance(raw, bool) or not isinstance(raw, (str, int)) or str(raw) == "":
                raise ValueError(f"Invalid Paymos query filter value for: {key}")
            raw_str = str(raw)
            if _CONTROL_OR_C1_RE.search(raw_str):
                raise ValueError(f"Query filter value contains control characters: {key}")
            try:
                raw_str.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ValueError(f"Query filter value must be valid UTF-8: {key}") from exc
            values = [raw_str]

        encoded_key = quote(key, safe="-._~")
        for value in values:
            parts.append(f"{encoded_key}={quote(value, safe='-._~')}")

    return "?" + "&".join(parts) if parts else ""


canonicalize_query = build_query


def normalize_signing_timestamp(timestamp: int | str) -> str:
    """Validate and normalize a positive Unix timestamp for request signing."""
    if isinstance(timestamp, bool):
        raise ValueError("Request timestamp must be a positive integer Unix timestamp.")
    if isinstance(timestamp, int):
        if timestamp < 1 or timestamp > MAX_UNIX_TIMESTAMP:
            raise ValueError(
                f"Request timestamp must be a positive Unix timestamp between 1 and {MAX_UNIX_TIMESTAMP}."
            )
        return str(timestamp)
    if isinstance(timestamp, str):
        if not _POSITIVE_UNIX_TS_RE.fullmatch(timestamp):
            raise ValueError(
                "Request timestamp must be a canonical positive integer string "
                "(1 to 12 ASCII digits, no leading zeros)."
            )
        return timestamp
    raise TypeError("Request timestamp must be an int or str.")


def validate_api_key(api_key: str) -> str:
    """Validate a Paymos API key identifier."""
    if not isinstance(api_key, str) or not _VALID_API_KEY_RE.fullmatch(api_key):
        raise ValueError(
            "api_key must be a non-empty printable ASCII string without whitespace, colons, or control characters."
        )
    return api_key


def validate_api_secret(api_secret: str) -> str:
    """Validate a Paymos API signing secret."""
    if (
        not isinstance(api_secret, str)
        or not api_secret.strip()
        or _CONTROL_OR_C1_RE.search(api_secret)
    ):
        raise ValueError("api_secret must be a non-empty string without control characters.")
    try:
        api_secret.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("api_secret must be valid UTF-8.") from exc
    return api_secret


def validate_request_path(path: str) -> str:
    """Validate a Paymos API request path against traversal and control-character injection."""
    if (
        not isinstance(path, str)
        or not path.isascii()
        or not path.startswith("/")
        or path.startswith("//")
        or _INVALID_PATH_RE.search(path)
    ):
        raise ValueError(
            "Request path must be ASCII, start with a single '/', and must not contain '?', '#', '\\', "
            "whitespace, or control characters."
        )
    if _BAD_PERCENT_ESCAPE_RE.search(path):
        raise ValueError("Request path contains malformed percent-encoding.")
    for segment in path.split("/"):
        if segment in (".", ".."):
            raise ValueError("Request path must not contain dot traversal segments ('.' or '..').")
        try:
            decoded = unquote(segment, errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("Request path contains invalid UTF-8 percent-encoding.") from exc
        if (
            decoded in (".", "..")
            or "/" in decoded
            or "\\" in decoded
            or "\x00" in decoded
            or _CONTROL_OR_C1_RE.search(decoded)
        ):
            raise ValueError(
                "Request path contains disallowed percent-encoded traversal, separator, or control characters."
            )
    return path


def string_to_sign(
    timestamp: int | str,
    method: str,
    path: str,
    query: str | Mapping[str, Any] | None = "",
    body: bytes | bytearray | memoryview | str | None = "",
) -> str:
    """Build the canonical Paymos string-to-sign."""
    ts_str = normalize_signing_timestamp(timestamp)
    if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
        raise ValueError("HTTP method must be a non-empty ASCII alphabetic token.")
    upper_method = method.upper()
    clean_path = validate_request_path(path)
    query_str = _normalize_query(query)
    body_hash = sha256_hex(body)
    return f"{ts_str}\n{upper_method}\n{clean_path}\n{query_str}\n{body_hash}"


def sign(secret: str, value: str) -> str:
    """Compute base64-encoded HMAC-SHA256 digest of ``value`` using ``secret``."""
    clean_secret = validate_api_secret(secret)
    digest = hmac.new(clean_secret.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def authorization_header(
    api_key: str,
    api_secret: str,
    timestamp: int | str,
    method: str,
    path: str,
    query: str | Mapping[str, Any] | None = "",
    body: bytes | bytearray | memoryview | str | None = "",
) -> str:
    """Compute the canonical ``Authorization: HMAC-SHA256 {api_key}:{signature}`` header value."""
    return sign_request(
        api_key=api_key,
        api_secret=api_secret,
        timestamp=timestamp,
        method=method,
        path=path,
        query=query,
        body=body,
    ).authorization


def _normalize_query(query: str | Mapping[str, Any] | None) -> str:
    if query is None or query == "" or query == "?":
        return ""
    if isinstance(query, Mapping):
        return build_query(query)
    if isinstance(query, str):
        if not query.isascii() or _INVALID_QUERY_RE.search(query):
            raise ValueError(
                "Request query must be ASCII and must not contain '#', whitespace, or control characters."
            )
        raw_q = query[1:] if query.startswith("?") else query
        if "?" in raw_q:
            raise ValueError("Request query must not contain multiple '?' characters.")
        if _BAD_PERCENT_ESCAPE_RE.search(raw_q):
            raise ValueError("Request query contains malformed percent-encoding.")
        return f"?{raw_q}" if raw_q else ""
    raise TypeError("Request query must be a string, mapping, or None.")


def sign_request(
    api_key: str,
    api_secret: str,
    timestamp: int | str,
    method: str,
    path: str,
    query: str | Mapping[str, Any] | None = "",
    body: bytes | bytearray | memoryview | str | None = "",
) -> SignedRequest:
    """Compute canonical Paymos HMAC-SHA256 request signing headers.

    Returns a :class:`SignedRequest` containing:
    - ``headers = {"Authorization": "HMAC-SHA256 {api_key}:{signature}", "X-Request-Timestamp": "{ts}"}``
    """
    clean_key = validate_api_key(api_key)
    clean_secret = validate_api_secret(api_secret)
    ts_str = normalize_signing_timestamp(timestamp)

    if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
        raise ValueError("HTTP method must be a non-empty ASCII alphabetic token.")
    upper_method = method.upper()
    clean_path = validate_request_path(path)
    query_str = _normalize_query(query)
    body_hash = sha256_hex(body)
    canonical = f"{ts_str}\n{upper_method}\n{clean_path}\n{query_str}\n{body_hash}"
    digest = hmac.new(clean_secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).digest()
    signature = base64.b64encode(digest).decode("ascii")
    authorization = f"{PAYMOS_AUTHORIZATION_SCHEME} {clean_key}:{signature}"
    headers = {
        "Authorization": authorization,
        PAYMOS_TIMESTAMP_HEADER: ts_str,
    }
    return SignedRequest(
        timestamp=ts_str,
        body_hash=body_hash,
        string_to_sign=canonical,
        signature=signature,
        authorization=authorization,
        headers=headers,
    )
