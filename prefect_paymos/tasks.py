"""Idiomatic Prefect 3 @task wrappers for the Paymos Merchant API."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from prefect import task

from .credentials import PaymosCredentials
from .webhooks import (
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    construct_webhook_event as _construct_webhook_event,
    verify_webhook_signature as _verify_webhook_signature,
)


@task(name="Paymos: Get Server Time")
def get_server_time(paymos_credentials: PaymosCredentials) -> dict[str, Any]:
    """Fetch Paymos API server Unix time via ``GET /v1/time``."""
    with paymos_credentials.get_client() as client:
        return client.get_time()


# ── Invoices (Payment API key: pk_*) ──────────────────────────────────────────


@task(name="Paymos: Create Invoice")
def create_invoice(
    paymos_credentials: PaymosCredentials,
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
    """Create a Paymos invoice via ``POST /v1/invoices``."""
    with paymos_credentials.get_client() as client:
        return client.create_invoice(
            project_id=project_id,
            amount=amount,
            currency=currency,
            external_order_id=external_order_id,
            network=network,
            customer_fee_percent=customer_fee_percent,
            client_id=client_id,
            products=products,
        )


@task(name="Paymos: Get Invoice")
def get_invoice(
    paymos_credentials: PaymosCredentials,
    invoice_id: str,
) -> dict[str, Any]:
    """Retrieve a Paymos invoice by ID via ``GET /v1/invoices/{id}``."""
    with paymos_credentials.get_client() as client:
        return client.get_invoice(invoice_id)


@task(name="Paymos: List Invoices")
def list_invoices(
    paymos_credentials: PaymosCredentials,
    *,
    limit: int | None = None,
    cursor: str | None = None,
    status: str | Sequence[str] | None = None,
    external_order_id: str | None = None,
    project_id: str | None = None,
    created_from: int | None = None,
    created_to: int | None = None,
) -> dict[str, Any]:
    """List Paymos invoices via ``GET /v1/invoices``."""
    with paymos_credentials.get_client() as client:
        return client.list_invoices(
            limit=limit,
            cursor=cursor,
            status=status,
            external_order_id=external_order_id,
            project_id=project_id,
            created_from=created_from,
            created_to=created_to,
        )


@task(name="Paymos: Cancel Invoice")
def cancel_invoice(
    paymos_credentials: PaymosCredentials,
    invoice_id: str,
    reason: str,
) -> dict[str, Any]:
    """Cancel a Paymos invoice via ``POST /v1/invoices/{id}/cancel``."""
    with paymos_credentials.get_client() as client:
        return client.cancel_invoice(invoice_id, reason)


@task(name="Paymos: Confirm Invoice Payment")
def confirm_invoice_payment(
    paymos_credentials: PaymosCredentials,
    invoice_id: str,
    *,
    currency: str,
    network: str,
) -> dict[str, Any]:
    """Lock asset and network for Host-to-Host checkout via ``POST /v1/invoices/{id}/confirm-payment``."""
    with paymos_credentials.get_client() as client:
        return client.confirm_invoice_payment(
            invoice_id,
            currency=currency,
            network=network,
        )


# ── Balances & Withdrawals (Payout API key: rk_*) ─────────────────────────────


@task(name="Paymos: Get Balances")
def get_balances(paymos_credentials: PaymosCredentials) -> list[dict[str, Any]]:
    """Retrieve unified available merchant balances per asset via ``GET /v1/balances``."""
    with paymos_credentials.get_client() as client:
        return client.get_balances()


@task(name="Paymos: Create Withdrawal")
def create_withdrawal(
    paymos_credentials: PaymosCredentials,
    *,
    destination_address: str,
    network: str,
    currency: str,
    amount: str,
    external_order_id: str,
) -> dict[str, Any]:
    """Create a single-recipient Paymos withdrawal via ``POST /v1/withdrawals``."""
    with paymos_credentials.get_client() as client:
        return client.create_withdrawal(
            destination_address=destination_address,
            network=network,
            currency=currency,
            amount=amount,
            external_order_id=external_order_id,
        )


@task(name="Paymos: Get Withdrawal")
def get_withdrawal(
    paymos_credentials: PaymosCredentials,
    withdrawal_id: str,
) -> dict[str, Any]:
    """Retrieve a Paymos withdrawal by ID via ``GET /v1/withdrawals/{id}``."""
    with paymos_credentials.get_client() as client:
        return client.get_withdrawal(withdrawal_id)


@task(name="Paymos: List Withdrawals")
def list_withdrawals(
    paymos_credentials: PaymosCredentials,
    *,
    limit: int | None = None,
    cursor: str | None = None,
    status: str | Sequence[str] | None = None,
    external_order_id: str | None = None,
    created_from: int | None = None,
    created_to: int | None = None,
) -> dict[str, Any]:
    """List Paymos withdrawals via ``GET /v1/withdrawals``."""
    with paymos_credentials.get_client() as client:
        return client.list_withdrawals(
            limit=limit,
            cursor=cursor,
            status=status,
            external_order_id=external_order_id,
            created_from=created_from,
            created_to=created_to,
        )


@task(name="Paymos: Cancel Withdrawal")
def cancel_withdrawal(
    paymos_credentials: PaymosCredentials,
    withdrawal_id: str,
    reason: str,
) -> dict[str, Any]:
    """Cancel a Paymos withdrawal via ``POST /v1/withdrawals/{id}/cancel``."""
    with paymos_credentials.get_client() as client:
        return client.cancel_withdrawal(withdrawal_id, reason)


# ── Refunds (Payment API key: pk_*) ───────────────────────────────────────────


@task(name="Paymos: Create Refund")
def create_refund(
    paymos_credentials: PaymosCredentials,
    *,
    invoice_id: str,
    mode: str,
    external_order_id: str,
) -> dict[str, Any]:
    """Create a server-calculated invoice refund (``full`` or ``overpayment``) via ``POST /v1/refunds``."""
    with paymos_credentials.get_client() as client:
        return client.create_refund(
            invoice_id=invoice_id,
            mode=mode,
            external_order_id=external_order_id,
        )


@task(name="Paymos: Get Refund")
def get_refund(
    paymos_credentials: PaymosCredentials,
    refund_id: str,
) -> dict[str, Any]:
    """Retrieve a Paymos refund by ID via ``GET /v1/refunds/{id}``."""
    with paymos_credentials.get_client() as client:
        return client.get_refund(refund_id)


@task(name="Paymos: List Refunds")
def list_refunds(
    paymos_credentials: PaymosCredentials,
    *,
    limit: int | None = None,
    cursor: str | None = None,
    invoice_id: str | None = None,
    status: str | Sequence[str] | None = None,
    created_from: str | None = None,
    created_to: str | None = None,
) -> dict[str, Any]:
    """List Paymos refunds via ``GET /v1/refunds``."""
    with paymos_credentials.get_client() as client:
        return client.list_refunds(
            limit=limit,
            cursor=cursor,
            invoice_id=invoice_id,
            status=status,
            created_from=created_from,
            created_to=created_to,
        )


# ── Payment Channels & Deposits (Payment API key: pk_*) ───────────────────────


@task(name="Paymos: Create Payment Channel")
def create_payment_channel(
    paymos_credentials: PaymosCredentials,
    *,
    project_id: str,
    external_id: str,
) -> dict[str, Any]:
    """Idempotently create or fetch a customer Payment Channel via ``POST /v1/payment-channels``."""
    with paymos_credentials.get_client() as client:
        return client.create_payment_channel(
            project_id=project_id,
            external_id=external_id,
        )


@task(name="Paymos: Get Payment Channel")
def get_payment_channel(
    paymos_credentials: PaymosCredentials,
    payment_channel_id: str,
) -> dict[str, Any]:
    """Retrieve a Payment Channel via ``GET /v1/payment-channels/{id}``."""
    with paymos_credentials.get_client() as client:
        return client.get_payment_channel(payment_channel_id)


@task(name="Paymos: List Payment Channels")
def list_payment_channels(
    paymos_credentials: PaymosCredentials,
    *,
    limit: int | None = None,
    cursor: str | None = None,
    status: str | Sequence[str] | None = None,
    external_id: str | None = None,
    project_id: str | None = None,
) -> dict[str, Any]:
    """List Payment Channels via ``GET /v1/payment-channels``."""
    with paymos_credentials.get_client() as client:
        return client.list_payment_channels(
            limit=limit,
            cursor=cursor,
            status=status,
            external_id=external_id,
            project_id=project_id,
        )


@task(name="Paymos: Block Payment Channel")
def block_payment_channel(
    paymos_credentials: PaymosCredentials,
    payment_channel_id: str,
) -> dict[str, Any]:
    """Block a Payment Channel via ``POST /v1/payment-channels/{id}/block``."""
    with paymos_credentials.get_client() as client:
        return client.block_payment_channel(payment_channel_id)


@task(name="Paymos: Unblock Payment Channel")
def unblock_payment_channel(
    paymos_credentials: PaymosCredentials,
    payment_channel_id: str,
) -> dict[str, Any]:
    """Unblock a Payment Channel via ``POST /v1/payment-channels/{id}/unblock``."""
    with paymos_credentials.get_client() as client:
        return client.unblock_payment_channel(payment_channel_id)


@task(name="Paymos: List Payment Channel Deposits")
def list_payment_channel_deposits(
    paymos_credentials: PaymosCredentials,
    *,
    limit: int | None = None,
    cursor: str | None = None,
    project_id: str | None = None,
    payment_channel_id: str | None = None,
    confirmed_from: int | None = None,
) -> dict[str, Any]:
    """Read one page of the confirmed Payment Channel deposit feed via ``GET /v1/payment-channel-deposits``."""
    with paymos_credentials.get_client() as client:
        return client.list_payment_channel_deposits(
            limit=limit,
            cursor=cursor,
            project_id=project_id,
            payment_channel_id=payment_channel_id,
            confirmed_from=confirmed_from,
        )


@task(name="Paymos: Get Payment Channel Deposit")
def get_payment_channel_deposit(
    paymos_credentials: PaymosCredentials,
    deposit_id: str,
) -> dict[str, Any]:
    """Retrieve a single Payment Channel deposit via ``GET /v1/payment-channel-deposits/{id}``."""
    with paymos_credentials.get_client() as client:
        return client.get_payment_channel_deposit(deposit_id)


# ── Webhooks ──────────────────────────────────────────────────────────────────


@task(name="Paymos: Verify Webhook Signature")
def verify_webhook_signature(
    paymos_credentials: PaymosCredentials,
    payload: bytes | bytearray | memoryview | str,
    signature_header: str | None,
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now: int | None = None,
) -> bool:
    """Verify a Paymos ``X-Webhook-Signature`` header fail-closed using ``paymos_credentials.webhook_secret``."""
    secret = (
        paymos_credentials.webhook_secret.get_secret_value()
        if paymos_credentials.webhook_secret is not None
        else None
    )
    return _verify_webhook_signature(
        payload,
        signature_header,
        secret,
        tolerance_seconds=tolerance_seconds,
        now=now,
    )


@task(name="Paymos: Construct Webhook Event")
def construct_webhook_event(
    paymos_credentials: PaymosCredentials,
    payload: bytes | bytearray | memoryview | str,
    signature_header: str | None,
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now: int | None = None,
) -> dict[str, Any]:
    """Verify a Paymos webhook signature and parse the validated JSON event envelope."""
    secret = paymos_credentials.get_webhook_secret()
    return _construct_webhook_event(
        payload,
        signature_header,
        secret,
        tolerance_seconds=tolerance_seconds,
        now=now,
    )
