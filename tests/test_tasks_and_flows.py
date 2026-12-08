"""Real Prefect 3 @task and @flow execution tests against a live HMAC-verifying local HTTP mock."""

from __future__ import annotations

import pytest
from prefect import flow
from prefect.testing.utilities import prefect_test_harness

from prefect_paymos import PaymosCredentials, build_webhook_signature_header
from prefect_paymos.signing import PAYMOS_TIMESTAMP_HEADER
from prefect_paymos.tasks import (
    block_payment_channel,
    cancel_invoice,
    cancel_withdrawal,
    confirm_invoice_payment,
    construct_webhook_event,
    create_invoice,
    create_payment_channel,
    create_refund,
    create_withdrawal,
    get_balances,
    get_invoice,
    get_payment_channel,
    get_payment_channel_deposit,
    get_refund,
    get_server_time,
    get_withdrawal,
    list_invoices,
    list_payment_channel_deposits,
    list_payment_channels,
    list_refunds,
    list_withdrawals,
    unblock_payment_channel,
    verify_webhook_signature,
)
from .conftest import (
    MockPaymosServer,
    TEST_PAYMENT_KEY,
    TEST_PAYMENT_SECRET,
    TEST_PAYOUT_KEY,
    TEST_PAYOUT_SECRET,
    TEST_WEBHOOK_SECRET,
)


def _creds(server: MockPaymosServer) -> PaymosCredentials:
    return PaymosCredentials(
        payment_api_key=TEST_PAYMENT_KEY,
        payment_api_secret=TEST_PAYMENT_SECRET,
        payout_api_key=TEST_PAYOUT_KEY,
        payout_api_secret=TEST_PAYOUT_SECRET,
        webhook_secret=TEST_WEBHOOK_SECRET,
        base_url=server.base_url,
        allow_insecure_http=True,
        timeout_seconds=10.0,
    )


def test_all_prefect_tasks_direct_fn_against_live_hmac_mock(mock_paymos_server: MockPaymosServer) -> None:
    creds = _creds(mock_paymos_server)

    assert get_server_time.fn(creds) == {"server_time": 1700000000}

    inv = create_invoice.fn(
        creds,
        project_id="prj_1",
        amount="49.00",
        currency="USD",
        external_order_id="ord_direct_1",
    )
    assert inv["invoice_id"] == "inv_live_mock_1"
    assert get_invoice.fn(creds, "inv_live_mock_1")["status"] == "paid"
    assert list_invoices.fn(creds, limit=10, status="paid")["items"][0]["invoice_id"] == "inv_live_mock_1"
    assert confirm_invoice_payment.fn(creds, "inv_live_mock_1", currency="USDT", network="TRC20")["status"] == "awaiting_payment"
    assert cancel_invoice.fn(creds, "inv_live_mock_1", "Cancelled by workflow")["status"] == "cancelled"

    balances = get_balances.fn(creds)
    assert [b["currency"] for b in balances] == ["USDT", "USDC", "XAUT"]

    wdr = create_withdrawal.fn(
        creds,
        destination_address="TWalletAddress",
        network="TRC20",
        currency="USDT",
        amount="100.00",
        external_order_id="payout_direct_1",
    )
    assert wdr["withdrawal_id"] == "wdr_mock_1"
    assert get_withdrawal.fn(creds, "wdr_mock_1")["status"] == "completed"
    assert list_withdrawals.fn(creds, limit=5)["items"][0]["withdrawal_id"] == "wdr_mock_1"
    assert cancel_withdrawal.fn(creds, "wdr_mock_1", "Operator cancelled")["status"] == "cancelled"

    ref = create_refund.fn(
        creds,
        invoice_id="inv_live_mock_1",
        mode="full",
        external_order_id="refund_direct_1",
    )
    assert ref["withdrawal_id"] == "wdr_refund_1"
    assert get_refund.fn(creds, "wdr_refund_1")["status"] == "completed"
    assert list_refunds.fn(creds, invoice_id="inv_live_mock_1")["items"][0]["withdrawal_id"] == "wdr_refund_1"

    channel = create_payment_channel.fn(creds, project_id="prj_1", external_id="cust-42")
    assert channel["id"] == "pc_mock_1"
    assert get_payment_channel.fn(creds, "pc_mock_1")["id"] == "pc_mock_1"
    assert list_payment_channels.fn(creds, project_id="prj_1")["items"][0]["id"] == "pc_mock_1"
    assert block_payment_channel.fn(creds, "pc_mock_1")["status"] == "blocked"
    assert unblock_payment_channel.fn(creds, "pc_mock_1")["status"] == "active"

    dep_page = list_payment_channel_deposits.fn(creds, payment_channel_id="pc_mock_1", limit=25)
    assert dep_page["next_cursor"] == "cur_next_1"
    assert get_payment_channel_deposit.fn(creds, "pcd_mock_1")["gross"] == "1150.00"

    raw_payload = (
        b'{"event_id":"evt_task_1","event_type":"invoice.paid","version":1,'
        b'"occurred_at":1700000000,"data":{"invoice_id":"inv_live_mock_1"}}'
    )
    sig_header = build_webhook_signature_header(TEST_WEBHOOK_SECRET, 1700000000, raw_payload)
    assert verify_webhook_signature.fn(creds, raw_payload, sig_header, now=1700000000) is True
    assert verify_webhook_signature.fn(creds, raw_payload + b" ", sig_header, now=1700000000) is False
    parsed_event = construct_webhook_event.fn(creds, raw_payload, sig_header, now=1700000000)
    assert parsed_event["event_id"] == "evt_task_1"

    # Confirm GET /v1/time was sent strictly unauthenticated.
    time_req = next(r for r in mock_paymos_server.recorded_requests if r["path"] == "/v1/time")
    assert "authorization" not in time_req["headers"]
    assert PAYMOS_TIMESTAMP_HEADER.lower() not in time_req["headers"]

    # Confirm real HMAC-SHA256 wire headers arrived on every authenticated request.
    authed = [r for r in mock_paymos_server.recorded_requests if r["path"] != "/v1/time"]
    assert len(authed) == 20
    for req in authed:
        assert req["headers"]["authorization"].startswith("HMAC-SHA256 ")
        assert req["headers"][PAYMOS_TIMESTAMP_HEADER.lower()].isdigit()


def test_real_prefect_flow_execution_with_wire_hmac_verification(mock_paymos_server: MockPaymosServer) -> None:
    creds = _creds(mock_paymos_server)
    webhook_body = (
        b'{"event_id":"evt_flow_1","event_type":"invoice.paid","version":1,'
        b'"occurred_at":1700000000,"data":{"invoice_id":"inv_live_mock_1"}}'
    )
    webhook_sig = build_webhook_signature_header(TEST_WEBHOOK_SECRET, 1700000000, webhook_body)

    @flow(name="paymos-e2e-verification-flow")
    def treasury_and_checkout_flow(block_name: str) -> dict:
        loaded_creds = PaymosCredentials.load(block_name)
        webhook_ok = verify_webhook_signature(
            loaded_creds,
            payload=webhook_body,
            signature_header=webhook_sig,
            now=1700000000,
        )
        invoice = create_invoice(
            loaded_creds,
            project_id="prj_1",
            amount="49.00",
            currency="USD",
            external_order_id="flow_order_1",
        )
        channel = create_payment_channel(
            loaded_creds,
            project_id="prj_1",
            external_id="cust-flow-42",
        )
        deposits = list_payment_channel_deposits(
            loaded_creds,
            payment_channel_id=channel["id"],
            limit=50,
        )
        balances = get_balances(loaded_creds)
        withdrawal = create_withdrawal(
            loaded_creds,
            destination_address="TTreasuryWallet",
            network="TRC20",
            currency="USDT",
            amount="250.00",
            external_order_id="flow_payout_1",
        )
        refund = create_refund(
            loaded_creds,
            invoice_id=invoice["invoice_id"],
            mode="overpayment",
            external_order_id="flow_refund_1",
        )
        return {
            "webhook_ok": webhook_ok,
            "invoice_id": invoice["invoice_id"],
            "channel_id": channel["id"],
            "next_cursor": deposits["next_cursor"],
            "balance_count": len(balances),
            "withdrawal_id": withdrawal["withdrawal_id"],
            "refund_id": refund["withdrawal_id"],
        }

    with prefect_test_harness(server_startup_timeout=60):
        PaymosCredentials.register_type_and_schema()
        creds.save("paymos-e2e-block", overwrite=True)
        result = treasury_and_checkout_flow("paymos-e2e-block")

    assert result == {
        "webhook_ok": True,
        "invoice_id": "inv_live_mock_1",
        "channel_id": "pc_mock_1",
        "next_cursor": "cur_next_1",
        "balance_count": 3,
        "withdrawal_id": "wdr_mock_1",
        "refund_id": "wdr_refund_1",
    }

    # Verify Payment vs Payout key isolation on the real HTTP wire.
    by_path = {(r["method"], r["path"]): r["headers"]["authorization"] for r in mock_paymos_server.recorded_requests}
    assert by_path[("POST", "/v1/invoices")].startswith(f"HMAC-SHA256 {TEST_PAYMENT_KEY}:")
    assert by_path[("POST", "/v1/payment-channels")].startswith(f"HMAC-SHA256 {TEST_PAYMENT_KEY}:")
    assert by_path[("GET", "/v1/payment-channel-deposits")].startswith(f"HMAC-SHA256 {TEST_PAYMENT_KEY}:")
    assert by_path[("POST", "/v1/refunds")].startswith(f"HMAC-SHA256 {TEST_PAYMENT_KEY}:")
    assert by_path[("GET", "/v1/balances")].startswith(f"HMAC-SHA256 {TEST_PAYOUT_KEY}:")
    assert by_path[("POST", "/v1/withdrawals")].startswith(f"HMAC-SHA256 {TEST_PAYOUT_KEY}:")
