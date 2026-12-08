"""Shared pytest fixtures for prefect-paymos tests."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

import pytest

from prefect_paymos.signing import PAYMOS_TIMESTAMP_HEADER, authorization_header

TEST_PAYMENT_KEY = "pk_test_prefect_key"
TEST_PAYMENT_SECRET = "sk_test_prefect_payment_secret"
TEST_PAYOUT_KEY = "rk_test_prefect_key"
TEST_PAYOUT_SECRET = "sk_test_prefect_payout_secret"
TEST_WEBHOOK_SECRET = "whsec_test_prefect_secret"


class MockPaymosServer:
    """In-process HTTP mock verifying canonical Paymos HMAC-SHA256 wire headers."""

    def __init__(self) -> None:
        self.recorded_requests: list[dict[str, Any]] = []
        self._key_secrets = {
            TEST_PAYMENT_KEY: TEST_PAYMENT_SECRET,
            TEST_PAYOUT_KEY: TEST_PAYOUT_SECRET,
        }

        server_ref = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw_body = self.rfile.read(length) if length > 0 else b""
                parsed = urlsplit(self.path)
                path = parsed.path
                query = f"?{parsed.query}" if parsed.query else ""

                auth_header = self.headers.get("Authorization")
                timestamp_header = self.headers.get(PAYMOS_TIMESTAMP_HEADER)

                record = {
                    "method": method,
                    "path": path,
                    "query": query,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "raw_body": raw_body,
                    "json_body": json.loads(raw_body.decode("utf-8")) if raw_body else None,
                }
                server_ref.recorded_requests.append(record)

                if path != "/v1/time":
                    if not auth_header or not timestamp_header:
                        self._send_json(
                            401,
                            {
                                "type": "about:blank",
                                "title": "Unauthorized",
                                "status": 401,
                                "detail": "Missing HMAC headers.",
                                "code": "unauthorized",
                            },
                        )
                        return

                    if not auth_header.startswith("HMAC-SHA256 ") or ":" not in auth_header[12:]:
                        self._send_json(
                            401,
                            {
                                "type": "about:blank",
                                "title": "Unauthorized",
                                "status": 401,
                                "detail": "Malformed Authorization header.",
                                "code": "invalid_signature",
                            },
                        )
                        return

                    api_key, _sig = auth_header[12:].split(":", 1)
                    secret = server_ref._key_secrets.get(api_key)
                    if secret is None:
                        self._send_json(
                            401,
                            {
                                "type": "about:blank",
                                "title": "Unauthorized",
                                "status": 401,
                                "detail": "Unknown API key.",
                                "code": "invalid_api_key",
                            },
                        )
                        return

                    expected_auth = authorization_header(
                        api_key=api_key,
                        api_secret=secret,
                        timestamp=timestamp_header,
                        method=method,
                        path=path,
                        query=query,
                        body=raw_body,
                    )
                    if auth_header != expected_auth:
                        self._send_json(
                            401,
                            {
                                "type": "about:blank",
                                "title": "Unauthorized",
                                "status": 401,
                                "detail": "Signature mismatch.",
                                "code": "invalid_signature",
                            },
                        )
                        return

                    # Enforce real Paymos key-scope separation on the server side too.
                    is_payout_route = path == "/v1/balances" or path.startswith("/v1/withdrawals")
                    if is_payout_route and not api_key.startswith("rk_"):
                        self._send_json(
                            403,
                            {
                                "type": "about:blank",
                                "title": "Forbidden",
                                "status": 403,
                                "detail": "Payout key required.",
                                "code": "payout_key_required",
                            },
                        )
                        return
                    if not is_payout_route and not api_key.startswith("pk_"):
                        self._send_json(
                            403,
                            {
                                "type": "about:blank",
                                "title": "Forbidden",
                                "status": 403,
                                "detail": "Payment key required.",
                                "code": "payment_key_required",
                            },
                        )
                        return

                status, payload = server_ref._route(method, path, record["json_body"])
                self._send_json(status, payload)

            def _send_json(self, status: int, payload: Any) -> None:
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.base_url = f"http://127.0.0.1:{self._httpd.server_port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def _route(self, method: str, path: str, body: dict[str, Any] | None) -> tuple[int, Any]:
        if method == "GET" and path == "/v1/time":
            return 200, {"server_time": 1700000000}
        if method == "POST" and path == "/v1/invoices":
            assert body is not None
            return 201, {
                "invoice_id": "inv_live_mock_1",
                "project_id": body["project_id"],
                "status": "awaiting_client",
                "is_final": False,
                "is_test": True,
                "payment_url": "https://pay.paymos.io/i/inv_live_mock_1",
                "order": {
                    "external_id": body["external_order_id"],
                    "amount": body["amount"],
                    "currency": body["currency"],
                },
                "created_at": 1700000000,
                "updated_at": 1700000000,
            }
        if method == "GET" and path == "/v1/invoices/inv_live_mock_1":
            return 200, {
                "invoice_id": "inv_live_mock_1",
                "project_id": "prj_1",
                "status": "paid",
                "is_final": True,
                "is_test": True,
                "payment_url": "https://pay.paymos.io/i/inv_live_mock_1",
                "order": {"external_id": "ord_1", "amount": "49.00", "currency": "USD"},
                "created_at": 1700000000,
                "updated_at": 1700000050,
            }
        if method == "GET" and path == "/v1/invoices":
            return 200, {"items": [{"invoice_id": "inv_live_mock_1", "status": "paid"}], "next_cursor": None}
        if method == "POST" and path == "/v1/invoices/inv_live_mock_1/cancel":
            return 200, {"invoice_id": "inv_live_mock_1", "status": "cancelled", "is_final": True}
        if method == "POST" and path == "/v1/invoices/inv_live_mock_1/confirm-payment":
            assert body is not None
            return 200, {
                "invoice_id": "inv_live_mock_1",
                "status": "awaiting_payment",
                "payment": {"currency": body["currency"], "network": body["network"], "expected": "49.00"},
            }
        if method == "GET" and path == "/v1/balances":
            return 200, [
                {"currency": "USDT", "available": "1250.50"},
                {"currency": "USDC", "available": "400.00"},
                {"currency": "XAUT", "available": "0.25"},
            ]
        if method == "POST" and path == "/v1/withdrawals":
            assert body is not None
            return 201, {
                "withdrawal_id": "wdr_mock_1",
                "external_order_id": body["external_order_id"],
                "status": "created",
                "is_final": False,
                "is_test": True,
                "amount": body["amount"],
                "currency": body["currency"],
                "network": body["network"],
                "destination_address": body["destination_address"],
                "created_at": 1700000100,
            }
        if method == "GET" and path == "/v1/withdrawals/wdr_mock_1":
            return 200, {"withdrawal_id": "wdr_mock_1", "status": "completed", "is_final": True}
        if method == "GET" and path == "/v1/withdrawals":
            return 200, {"items": [{"withdrawal_id": "wdr_mock_1", "status": "completed"}], "next_cursor": None}
        if method == "POST" and path == "/v1/withdrawals/wdr_mock_1/cancel":
            return 200, {"withdrawal_id": "wdr_mock_1", "status": "cancelled", "is_final": True}
        if method == "POST" and path == "/v1/refunds":
            assert body is not None
            return 201, {
                "withdrawal_id": "wdr_refund_1",
                "invoice_id": body["invoice_id"],
                "mode": body["mode"],
                "external_order_id": body["external_order_id"],
                "status": "created",
                "is_final": False,
                "is_test": True,
                "amount": "49.00",
                "currency": "USDT",
                "network": "TRC20",
                "destination_address": "TFirstSender",
                "first_sender": "TFirstSender",
                "created_at": 1700000200,
            }
        if method == "GET" and path == "/v1/refunds/wdr_refund_1":
            return 200, {"withdrawal_id": "wdr_refund_1", "mode": "full", "status": "completed"}
        if method == "GET" and path == "/v1/refunds":
            return 200, {"items": [{"withdrawal_id": "wdr_refund_1", "status": "completed"}], "next_cursor": None}
        if method == "POST" and path == "/v1/payment-channels":
            assert body is not None
            return 201, {
                "id": "pc_mock_1",
                "project_id": body["project_id"],
                "external_id": body["external_id"],
                "status": "active",
                "is_accepting_payments": True,
                "is_fully_provisioned": True,
                "is_test": True,
                "networks": [],
                "created_at": 1700000000,
                "updated_at": 1700000000,
            }
        if method == "GET" and path == "/v1/payment-channels/pc_mock_1":
            return 200, {"id": "pc_mock_1", "status": "active", "external_id": "cust-42"}
        if method == "GET" and path == "/v1/payment-channels":
            return 200, {"items": [{"id": "pc_mock_1", "status": "active"}], "next_cursor": None}
        if method == "POST" and path == "/v1/payment-channels/pc_mock_1/block":
            return 200, {"id": "pc_mock_1", "status": "blocked", "is_accepting_payments": False}
        if method == "POST" and path == "/v1/payment-channels/pc_mock_1/unblock":
            return 200, {"id": "pc_mock_1", "status": "active", "is_accepting_payments": True}
        if method == "GET" and path == "/v1/payment-channel-deposits":
            return 200, {
                "items": [{"id": "pcd_mock_1", "currency": "USDC", "gross": "1150.00", "status": "confirmed"}],
                "next_cursor": "cur_next_1",
            }
        if method == "GET" and path == "/v1/payment-channel-deposits/pcd_mock_1":
            return 200, {"id": "pcd_mock_1", "currency": "USDC", "gross": "1150.00", "status": "confirmed"}
        return 404, {
            "type": "about:blank",
            "title": "Not Found",
            "status": 404,
            "detail": f"Unmocked route: {method} {path}",
            "code": "not_found",
        }

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5.0)


@pytest.fixture
def mock_paymos_server() -> MockPaymosServer:
    server = MockPaymosServer()
    server.start()
    try:
        yield server
    finally:
        server.stop()
