"""Endpoint parity, retry safety, redirect blocking, and error mapping tests for PaymosClient."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from prefect_paymos import (
    PAYMOS_TIMESTAMP_HEADER,
    PAYMOS_USER_AGENT,
    PaymosApiError,
    PaymosAuthenticationError,
    PaymosClient,
    PaymosConfigurationError,
    PaymosConflictError,
    PaymosError,
    PaymosGoneError,
    PaymosNotFoundError,
    PaymosPermissionError,
    PaymosRateLimitError,
    PaymosServerError,
    PaymosUnavailableError,
    PaymosValidationError,
)
from prefect_paymos.client import MAX_RESPONSE_BYTES
from prefect_paymos.errors import MAX_PARSED_RETRY_AFTER_SECONDS, parse_retry_after_seconds


def test_complete_merchant_api_endpoint_parity_with_python_sdk() -> None:
    calls: list[tuple[str, str, str | None, str | None, str | None, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        target = request.url.path + (f"?{request.url.query.decode('ascii')}" if request.url.query else "")
        body_text = request.content.decode("utf-8") if request.content else None
        calls.append(
            (
                request.method,
                target,
                request.headers.get("Authorization"),
                request.headers.get(PAYMOS_TIMESTAMP_HEADER),
                body_text,
                request.headers["User-Agent"],
            )
        )
        if request.url.path == "/v1/balances":
            return httpx.Response(200, json=[{"currency": "USDT", "available": "100.00"}])
        return httpx.Response(200, json={"items": [], "next_cursor": None})

    with PaymosClient(
        payment_api_key="pk_test_key",
        payment_api_secret="sk_test_pay",
        payout_api_key="rk_test_key",
        payout_api_secret="sk_test_out",
        transport=httpx.MockTransport(handler),
        max_retries=0,
        clock=lambda: 1700000000,
    ) as client:
        client.get_time()
        client.create_invoice(project_id="prj_1", amount="10.00", currency="USD", external_order_id="ord_1")
        client.get_invoice("inv_1")
        client.list_invoices(limit=10, status=["paid_over", "paid"])
        client.cancel_invoice("inv_1", "Customer cancelled")
        client.confirm_invoice_payment("inv_1", currency="USDT", network="TRC20")
        client.simulate_invoice_payment("inv_1", stage="paid")

        client.get_balances()
        client.create_withdrawal(
            destination_address="TAddr",
            network="TRC20",
            currency="USDT",
            amount="5.00",
            external_order_id="w_1",
        )
        client.get_withdrawal("wdr_1")
        client.list_withdrawals(limit=5, status="completed")
        client.cancel_withdrawal("wdr_1", "Duplicate request")
        client.simulate_withdrawal_completion("wdr_1")

        client.create_payment_channel(project_id="prj_1", external_id="cust-42")
        client.get_payment_channel("pc_1")
        client.list_payment_channels(project_id="prj_1", status=["blocked", "active"])
        client.block_payment_channel("pc_1")
        client.unblock_payment_channel("pc_1")
        client.simulate_payment_channel_deposit("pc_1", amount="25.00", currency="USDT", network="TRC20")
        client.get_payment_channel_deposit("pcd_1")
        client.list_payment_channel_deposits(payment_channel_id="pc_1", confirmed_from=1700000000)

        client.create_refund(invoice_id="inv_1", mode="full", external_order_id="ref_1")
        client.get_refund("wdr_ref_1")
        client.list_refunds(invoice_id="inv_1", created_from="2026-10-01T00:00:00Z")
        client.simulate_refund("wdr_ref_1", status="completed")

    expected_routes = [
        ("GET", "/v1/time", None),
        ("POST", "/v1/invoices", "pk_test_key"),
        ("GET", "/v1/invoices/inv_1", "pk_test_key"),
        ("GET", "/v1/invoices?limit=10&status=paid&status=paid_over", "pk_test_key"),
        ("POST", "/v1/invoices/inv_1/cancel", "pk_test_key"),
        ("POST", "/v1/invoices/inv_1/confirm-payment", "pk_test_key"),
        ("POST", "/v1/sandbox/invoices/inv_1/simulate-payment", "pk_test_key"),
        ("GET", "/v1/balances", "rk_test_key"),
        ("POST", "/v1/withdrawals", "rk_test_key"),
        ("GET", "/v1/withdrawals/wdr_1", "rk_test_key"),
        ("GET", "/v1/withdrawals?limit=5&status=completed", "rk_test_key"),
        ("POST", "/v1/withdrawals/wdr_1/cancel", "rk_test_key"),
        ("POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion", "rk_test_key"),
        ("POST", "/v1/payment-channels", "pk_test_key"),
        ("GET", "/v1/payment-channels/pc_1", "pk_test_key"),
        ("GET", "/v1/payment-channels?project_id=prj_1&status=active&status=blocked", "pk_test_key"),
        ("POST", "/v1/payment-channels/pc_1/block", "pk_test_key"),
        ("POST", "/v1/payment-channels/pc_1/unblock", "pk_test_key"),
        ("POST", "/v1/sandbox/payment-channels/pc_1/simulate-deposit", "pk_test_key"),
        ("GET", "/v1/payment-channel-deposits/pcd_1", "pk_test_key"),
        ("GET", "/v1/payment-channel-deposits?confirmed_from=1700000000&payment_channel_id=pc_1", "pk_test_key"),
        ("POST", "/v1/refunds", "pk_test_key"),
        ("GET", "/v1/refunds/wdr_ref_1", "pk_test_key"),
        ("GET", "/v1/refunds?created_from=2026-10-01T00%3A00%3A00Z&invoice_id=inv_1", "pk_test_key"),
        ("POST", "/v1/sandbox/refunds/wdr_ref_1/simulate", "pk_test_key"),
    ]

    assert len(calls) == 25
    actual_routes = [
        (
            method,
            target,
            None if auth is None else auth.removeprefix("HMAC-SHA256 ").split(":", 1)[0],
        )
        for method, target, auth, _ts, _body, _ua in calls
    ]
    assert actual_routes == expected_routes
    # GET /v1/time must be strictly unauthenticated (no Authorization and no X-Request-Timestamp).
    assert calls[0][2] is None
    assert calls[0][3] is None
    assert all(ua == PAYMOS_USER_AGENT for *_rest, ua in calls)
    # Empty-body POSTs must send no body at all.
    assert calls[12][4] is None  # simulate_withdrawal_completion
    assert calls[16][4] is None  # block_payment_channel
    assert calls[17][4] is None  # unblock_payment_channel
    # simulate_payment_channel_deposit omits stage when None.
    assert json.loads(calls[18][4] or "{}") == {"amount": "25.00", "currency": "USDT", "network": "TRC20"}


def test_fiat_invoice_rejects_network_pinning() -> None:
    with PaymosClient(payment_api_key="pk_test_1", payment_api_secret="sk_test_1") as client:
        with pytest.raises(PaymosConfigurationError, match="fiat-priced"):
            client.create_invoice(
                project_id="prj_1",
                amount="10.00",
                currency="USD",
                network="TRC20",
                external_order_id="ord-fiat-net",
            )


def test_safe_retry_policy() -> None:
    # 1. GET retries on ConnectError and 503.
    get_attempts = 0
    sleeps: list[float] = []

    def flaky_get(request: httpx.Request) -> httpx.Response:
        nonlocal get_attempts
        get_attempts += 1
        if get_attempts == 1:
            raise httpx.ConnectError("temporary network failure")
        if get_attempts == 2:
            return httpx.Response(503, json={"detail": "try again"})
        return httpx.Response(200, json={"invoice_id": "inv_ok"})

    with PaymosClient(
        payment_api_key="pk_test_1",
        payment_api_secret="sk_test_1",
        transport=httpx.MockTransport(flaky_get),
        max_retries=2,
        base_delay_seconds=0.01,
        sleep=sleeps.append,
    ) as client:
        assert client.get_invoice("inv_ok") == {"invoice_id": "inv_ok"}
    assert get_attempts == 3
    assert len(sleeps) == 2

    # 2. POST NEVER retries on transport error or 503.
    post_err_attempts = 0

    def failing_post(request: httpx.Request) -> httpx.Response:
        nonlocal post_err_attempts
        post_err_attempts += 1
        return httpx.Response(503, json={"detail": "backend unavailable"})

    with PaymosClient(
        payment_api_key="pk_test_1",
        payment_api_secret="sk_test_1",
        transport=httpx.MockTransport(failing_post),
        max_retries=2,
        base_delay_seconds=0.0,
        sleep=lambda _d: None,
    ) as client:
        with pytest.raises(PaymosUnavailableError):
            client.create_invoice(project_id="prj_1", amount="10.00", currency="USD", external_order_id="o1")
    assert post_err_attempts == 1

    # 3. Non-idempotent POST does NOT retry 429; idempotent POST (external_order_id) retries 429.
    non_idemp_attempts = 0

    def rate_limited_non_idemp(request: httpx.Request) -> httpx.Response:
        nonlocal non_idemp_attempts
        non_idemp_attempts += 1
        return httpx.Response(429, headers={"Retry-After": "0"}, json={"detail": "slow down"})

    with PaymosClient(
        payment_api_key="pk_test_1",
        payment_api_secret="sk_test_1",
        transport=httpx.MockTransport(rate_limited_non_idemp),
        max_retries=2,
        base_delay_seconds=0.0,
        sleep=lambda _d: None,
    ) as client:
        with pytest.raises(PaymosRateLimitError):
            client.cancel_invoice("inv_1", "reason")
    assert non_idemp_attempts == 1

    idemp_attempts = 0

    def rate_limited_idemp(request: httpx.Request) -> httpx.Response:
        nonlocal idemp_attempts
        idemp_attempts += 1
        if idemp_attempts == 1:
            return httpx.Response(429, headers={"Retry-After": "0"}, json={"detail": "slow down"})
        return httpx.Response(201, json={"invoice_id": "inv_retried"})

    with PaymosClient(
        payment_api_key="pk_test_1",
        payment_api_secret="sk_test_1",
        transport=httpx.MockTransport(rate_limited_idemp),
        max_retries=2,
        base_delay_seconds=0.0,
        sleep=lambda _d: None,
    ) as client:
        assert client.create_invoice(
            project_id="prj_1", amount="10.00", currency="USD", external_order_id="o-retry"
        ) == {"invoice_id": "inv_retried"}
    assert idemp_attempts == 2


def test_redirects_are_not_followed() -> None:
    calls = 0

    def redirect_handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(302, headers={"Location": "http://evil.example/steal"})

    with PaymosClient(
        payment_api_key="pk_test_1",
        payment_api_secret="sk_test_1",
        transport=httpx.MockTransport(redirect_handler),
        max_retries=0,
    ) as client:
        with pytest.raises(PaymosApiError) as exc_info:
            client.get_invoice("inv_1")
    assert exc_info.value.status == 302
    assert calls == 1


@pytest.mark.parametrize(
    ("status", "expected_cls"),
    [
        (400, PaymosValidationError),
        (401, PaymosAuthenticationError),
        (403, PaymosPermissionError),
        (404, PaymosNotFoundError),
        (409, PaymosConflictError),
        (410, PaymosGoneError),
        (429, PaymosRateLimitError),
        (500, PaymosServerError),
        (503, PaymosUnavailableError),
    ],
)
def test_api_error_status_hierarchy(status: int, expected_cls: type[PaymosApiError]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status,
            json={
                "type": "about:blank",
                "title": "Error",
                "status": status,
                "detail": "Failure detail",
                "code": "sample_code",
            },
        )

    with PaymosClient(
        payment_api_key="pk_test_1",
        payment_api_secret="sk_test_1",
        transport=httpx.MockTransport(handler),
        max_retries=0,
    ) as client:
        with pytest.raises(expected_cls) as exc_info:
            client.get_invoice("inv_1")
    assert isinstance(exc_info.value, PaymosApiError)
    assert isinstance(exc_info.value, PaymosError)
    assert exc_info.value.status == status
    assert exc_info.value.code == "sample_code"


def test_streaming_response_cap_rejects_oversized_content_length_without_reading() -> None:
    stream_read = False

    class _NeverReadStream(httpx.SyncByteStream):
        def __iter__(self):
            nonlocal stream_read
            stream_read = True
            yield b"should-not-be-read"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Length": str(MAX_RESPONSE_BYTES + 1)},
            stream=_NeverReadStream(),
        )

    with PaymosClient(
        payment_api_key="pk_test_1",
        payment_api_secret="sk_test_1",
        transport=httpx.MockTransport(handler),
        max_retries=0,
    ) as client:
        with pytest.raises(PaymosError, match="exceeded maximum allowed size"):
            client.get_invoice("inv_1")

    assert stream_read is False


def test_streaming_response_cap_aborts_oversized_chunked_body_incrementally() -> None:
    chunks_yielded = 0

    class _OversizedChunkedStream(httpx.SyncByteStream):
        def __iter__(self):
            nonlocal chunks_yielded
            chunk = b"x" * (1024 * 1024)  # 1 MiB
            for _ in range(25):  # 25 MiB total if fully buffered
                chunks_yielded += 1
                yield chunk

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=_OversizedChunkedStream())

    with PaymosClient(
        payment_api_key="pk_test_1",
        payment_api_secret="sk_test_1",
        transport=httpx.MockTransport(handler),
        max_retries=0,
    ) as client:
        with pytest.raises(PaymosError, match="exceeded maximum allowed size"):
            client.get_invoice("inv_1")

    # Stops on the 11th 1 MiB chunk (10 MiB cap), never reading all 25 chunks.
    assert chunks_yielded == 11


def test_corrupt_gzip_decoding_error_wrapped_in_paymos_error_and_not_retried() -> None:
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(
            200,
            headers={"Content-Encoding": "gzip"},
            content=b"not-valid-gzip-bytes",
        )

    with PaymosClient(
        payment_api_key="pk_test_1",
        payment_api_secret="sk_test_1",
        transport=httpx.MockTransport(handler),
        max_retries=2,
        base_delay_seconds=0.0,
        sleep=lambda _d: None,
    ) as client:
        with pytest.raises(PaymosError, match="could not be decoded"):
            client.get_invoice("inv_1")

    assert attempts == 1


def test_retryable_429_does_not_read_body_before_retrying() -> None:
    body_read_on_429 = False
    attempts = 0

    class _TrackedStream(httpx.SyncByteStream):
        def __iter__(self):
            nonlocal body_read_on_429
            body_read_on_429 = True
            yield b'{"detail":"slow down"}'

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(429, headers={"Retry-After": "0"}, stream=_TrackedStream())
        return httpx.Response(200, json={"invoice_id": "inv_1"})

    with PaymosClient(
        payment_api_key="pk_test_1",
        payment_api_secret="sk_test_1",
        transport=httpx.MockTransport(handler),
        max_retries=1,
        base_delay_seconds=0.0,
        sleep=lambda _d: None,
    ) as client:
        assert client.get_invoice("inv_1") == {"invoice_id": "inv_1"}

    assert attempts == 2
    assert body_read_on_429 is False


@pytest.mark.parametrize("bad_char", ['"', "<", ">", "{", "}", "|", "^", "`"])
def test_signed_path_rejects_characters_mutated_by_httpx(bad_char: str) -> None:
    with PaymosClient(payment_api_key="pk_test_1", payment_api_secret="sk_test_1") as client:
        with pytest.raises(PaymosConfigurationError):
            client.request("GET", f"/v1/invoices/inv{bad_char}1")


def test_detects_httpx_wire_path_divergence_before_sending(monkeypatch: pytest.MonkeyPatch) -> None:
    sent = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal sent
        sent += 1
        return httpx.Response(200, json={})

    with PaymosClient(
        payment_api_key="pk_test_1",
        payment_api_secret="sk_test_1",
        transport=httpx.MockTransport(handler),
        max_retries=0,
    ) as client:
        real_build = client._client.build_request

        def mutated_build(method: str, url: str, **kwargs: Any) -> httpx.Request:
            req = real_build(method, url, **kwargs)
            return httpx.Request(method, "https://api.paymos.io/v1/mutated", headers=req.headers)

        monkeypatch.setattr(client._client, "build_request", mutated_build)
        with pytest.raises(PaymosConfigurationError, match="diverged"):
            client.get_invoice("inv_1")

    assert sent == 0


def test_retry_after_monotonicity_and_http_date_with_injected_clock() -> None:
    # Monotonic across delta-seconds boundaries including 10 -> 11+ digit inputs.
    parsed_values = [
        parse_retry_after_seconds({"Retry-After": raw})
        for raw in ("0", "5", "100", "9999999999", "10000000000", "9" * 5000)
    ]
    assert all(v is not None for v in parsed_values)
    for earlier, later in zip(parsed_values, parsed_values[1:]):
        assert earlier <= later
    assert parsed_values[0] == 0.0
    assert parsed_values[1] == 5.0
    assert parsed_values[2] == 100.0
    assert parsed_values[-1] == MAX_PARSED_RETRY_AFTER_SECONDS

    # HTTP-date uses injected client clock and caps sleep delay at MAX_RETRY_DELAY_SECONDS.
    # Tue, 14 Nov 2023 22:13:20 GMT == Unix 1700000000; +12s == 22:13:32 GMT.
    sleeps: list[float] = []
    attempts = 0

    def date_429_handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(
                429,
                headers={"Retry-After": "Tue, 14 Nov 2023 22:13:32 GMT"},
                json={"detail": "wait"},
            )
        if attempts == 2:
            return httpx.Response(
                429,
                headers={"Retry-After": "Tue, 14 Nov 2023 22:15:20 GMT"},  # +120s -> clamped to 30s
                json={"detail": "wait longer"},
            )
        return httpx.Response(200, json={"invoice_id": "inv_ok"})

    with PaymosClient(
        payment_api_key="pk_test_1",
        payment_api_secret="sk_test_1",
        transport=httpx.MockTransport(date_429_handler),
        max_retries=2,
        base_delay_seconds=0.1,
        clock=lambda: 1700000000.0,
        sleep=sleeps.append,
    ) as client:
        assert client.get_invoice("inv_ok") == {"invoice_id": "inv_ok"}

    assert sleeps == [12.0, 30.0]


def test_block_and_unblock_payment_channel_are_idempotent_on_429_only() -> None:
    for method_name in ("block_payment_channel", "unblock_payment_channel"):
        attempts_429 = 0

        def handler_429(request: httpx.Request) -> httpx.Response:
            nonlocal attempts_429
            attempts_429 += 1
            if attempts_429 == 1:
                return httpx.Response(429, headers={"Retry-After": "0"}, json={"detail": "slow down"})
            return httpx.Response(200, json={"id": "pc_1", "status": "active"})

        with PaymosClient(
            payment_api_key="pk_test_1",
            payment_api_secret="sk_test_1",
            transport=httpx.MockTransport(handler_429),
            max_retries=1,
            base_delay_seconds=0.0,
            sleep=lambda _d: None,
        ) as client:
            res = getattr(client, method_name)("pc_1")
            assert res["id"] == "pc_1"
        assert attempts_429 == 2

        attempts_503 = 0

        def handler_503(request: httpx.Request) -> httpx.Response:
            nonlocal attempts_503
            attempts_503 += 1
            return httpx.Response(503, json={"detail": "down"})

        with PaymosClient(
            payment_api_key="pk_test_1",
            payment_api_secret="sk_test_1",
            transport=httpx.MockTransport(handler_503),
            max_retries=2,
            base_delay_seconds=0.0,
            sleep=lambda _d: None,
        ) as client:
            with pytest.raises(PaymosUnavailableError):
                getattr(client, method_name)("pc_1")
        assert attempts_503 == 1

