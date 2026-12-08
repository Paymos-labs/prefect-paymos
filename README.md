# prefect-paymos

[![PyPI version](https://img.shields.io/badge/version-1.0.0-FF6B35)](https://github.com/Paymos-labs/prefect-paymos)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)](https://github.com/Paymos-labs/prefect-paymos)
[![Prefect 3](https://img.shields.io/badge/prefect-%3E%3D3.0.0-070E10)](https://docs.prefect.io/integrations)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/Paymos-labs/prefect-paymos/blob/main/LICENSE)

Official **Prefect 3** integration for [Paymos](https://paymos.io) — a custodial crypto payment processor for stablecoins and tokenized gold.

Orchestrate invoice creation, Payment Channel deposit reconciliation, automated balance sweeps, single-recipient payouts, server-calculated refunds, and fail-closed webhook verification directly inside Prefect 3 flows.

![Paymos from invoice to settled balance](https://raw.githubusercontent.com/Paymos-labs/prefect-paymos/v1.0.0/docs/images/paymos-overview-poster.webp)

---

## Why Paymos with Prefect 3

- **4 stablecoins + 1 gold-backed asset:** Accept **USDT, USDC, USD1, DAI** (stablecoins) and **XAUT** (gold-backed asset) across **13 mainnet networks** for deposits (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `PLASMA`, `SUI`) and **11 networks** for withdrawals (`NEAR` and `SUI` are deposit-only).
- **Unified balance per asset:** Double-entry merchant ledger with no reserves, no rolling reserves, and no settlement holding periods. Custodied balances are never lent out, staked, or used to generate yield.
- **Transparent economics:** **1.0%** standard incoming processing fee (configurable `0–100%` pass-through to the payer; **0.3%** Enterprise rate available on request), **0% Paymos withdrawal commission** (subsidised network fee only), and **100% of `amount + fee` returned** on failed or cancelled payouts.
- **Strict key-scope isolation:** `PaymosCredentials` keeps **Payment API keys (`pk_*`)**, **Payout API keys (`rk_*`)**, and **Webhook secrets (`whsec_*`)** separate. Payment tasks fail closed without Payment keys; balance and withdrawal tasks fail closed without Payout keys.
- **Automated AML screening & payout controls:** Production deposits and withdrawals are automatically screened. The withdrawal address whitelist is off by default (opt-in by the merchant Owner; live API payouts require a Payout key IP allowlist while the whitelist is off).
- **Self-serve onboarding (~10 minutes to first mainnet payment):** Single API origin `https://api.paymos.io` for both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`), with no KYC or KYB documents gating sign-up or Production access.

---

## Installation

```bash
pip install prefect-paymos
```

Requires **Python 3.11+**, **`prefect>=3.0.0`**, **`httpx>=0.27.0`**, and **`pydantic>=2.0.0`**.

Register the `PaymosCredentials` block type with your Prefect server or Prefect Cloud workspace:

```bash
prefect block register -m prefect_paymos
```

---

## Quick Start

### 1. Save a `PaymosCredentials` Block

Create and persist a Prefect 3 `PaymosCredentials` block (sensitive fields use Pydantic `SecretStr` and are encrypted/masked in Prefect):

```python
import os
from prefect_paymos import PaymosCredentials

credentials = PaymosCredentials(
    payment_api_key=os.environ["PAYMOS_PAYMENT_API_KEY"],        # pk_live_... or pk_test_...
    payment_api_secret=os.environ["PAYMOS_PAYMENT_API_SECRET"],
    payout_api_key=os.environ["PAYMOS_PAYOUT_API_KEY"],          # rk_live_... or rk_test_...
    payout_api_secret=os.environ["PAYMOS_PAYOUT_API_SECRET"],
    webhook_secret=os.environ["PAYMOS_WEBHOOK_SECRET"],          # whsec_...
)
credentials.save("paymos-prod", overwrite=True)
```

> **Least-privilege deployments:** If a flow only polls deposits or creates invoices, omit `payout_api_key` and `payout_api_secret`. Any accidental call to a payout task fails closed locally with `PaymosConfigurationError` before any network request is made.

### 2. Orchestrate Payments, Reconciliation, and Payouts in a Prefect `@flow`

```python
from decimal import Decimal
from prefect import flow
from prefect_paymos import PaymosCredentials
from prefect_paymos.tasks import (
    create_invoice,
    create_withdrawal,
    get_balances,
    list_payment_channel_deposits,
    verify_webhook_signature,
)


@flow(name="paymos-treasury-reconciliation")
def paymos_treasury_flow(
    project_id: str,
    last_deposit_cursor: str | None = None,
    treasury_address: str | None = None,
) -> dict:
    creds = PaymosCredentials.load("paymos-prod")

    # 1. Read the latest confirmed Payment Channel deposits (persist next_cursor between runs)
    deposit_page = list_payment_channel_deposits(
        creds,
        project_id=project_id,
        cursor=last_deposit_cursor,
        limit=100,
    )

    # 2. Check unified available balances per asset (requires rk_* Payout key)
    balances = get_balances(creds)
    usdt = next((b for b in balances if b["currency"] == "USDT"), None)

    # 3. Optionally trigger an idempotent single-recipient treasury payout
    withdrawal = None
    if treasury_address and usdt and Decimal(usdt["available"]) >= Decimal("500"):
        withdrawal = create_withdrawal(
            creds,
            destination_address=treasury_address,
            network="TRC20",
            currency="USDT",
            amount="250.00",
            external_order_id="treasury-sweep-2026-12-08",
        )

    # 4. Create a fiat-priced checkout invoice (omit `network` so the payer picks asset & chain)
    invoice = create_invoice(
        creds,
        project_id=project_id,
        amount="99.00",
        currency="USD",
        external_order_id="inv-order-2026-12-08",
    )

    return {
        "confirmed_deposits": len(deposit_page["items"]),
        "next_cursor": deposit_page["next_cursor"],
        "balances": balances,
        "withdrawal_id": withdrawal["withdrawal_id"] if withdrawal else None,
        "checkout_url": invoice["payment_url"],
    }


@flow(name="paymos-webhook-ingest")
def process_paymos_webhook(raw_body: bytes, signature_header: str) -> bool:
    creds = PaymosCredentials.load("paymos-prod")
    return verify_webhook_signature(
        creds,
        payload=raw_body,
        signature_header=signature_header,
        tolerance_seconds=300,
    )
```

### 3. Direct `PaymosClient` Usage

`PaymosCredentials.get_client()` returns a context-managed `PaymosClient` backed by `httpx`:

```python
from prefect_paymos import PaymosCredentials

creds = PaymosCredentials.load("paymos-prod")

with creds.get_client() as client:
    server_time = client.get_time()
    channel = client.create_payment_channel(
        project_id="prj_01...",
        external_id="customer-42",
    )
    refund = client.create_refund(
        invoice_id="inv_74BPZFhr9qy9Uz2fbRkdJX",
        mode="overpayment",
        external_order_id="refund-order-42",
    )
```

---

## Product Screenshots

| Merchant Dashboard — Paid Invoice & Refunds | Unified Per-Asset Balances & Withdrawals |
|---|---|
| ![Paymos Merchant Dashboard paid invoice](https://raw.githubusercontent.com/Paymos-labs/prefect-paymos/v1.0.0/docs/images/order-paid-dashboard.webp) | ![Paymos unified per-asset balances](https://raw.githubusercontent.com/Paymos-labs/prefect-paymos/v1.0.0/docs/images/balance-overview.webp) |

| Webhook Delivery Logs (`X-Webhook-Signature`) | Payment Channel Deposits |
|---|---|
| ![Paymos webhook delivery logs](https://raw.githubusercontent.com/Paymos-labs/prefect-paymos/v1.0.0/docs/images/webhooks-delivered.webp) | ![Paymos Payment Channel deposit](https://raw.githubusercontent.com/Paymos-labs/prefect-paymos/v1.0.0/docs/images/channel-deposits.webp) |

| Hosted Checkout — Asset & Network Selection | Hosted Checkout — Live Payment Screen |
|---|---|
| ![Paymos hosted checkout token and network picker](https://raw.githubusercontent.com/Paymos-labs/prefect-paymos/v1.0.0/docs/images/store-checkout.webp) | ![Paymos hosted checkout live payment](https://raw.githubusercontent.com/Paymos-labs/prefect-paymos/v1.0.0/docs/images/live-payment.webp) |

---

## Security & Protocol Guarantees

- **Canonical HMAC-SHA256 Request Signing:** Every authenticated request sends `Authorization: HMAC-SHA256 {api_key}:{base64_signature}` and `X-Request-Timestamp: {unix_seconds}` computed over `{timestamp}\n{METHOD}\n{path}\n{query}\n{body_hash}` where `body_hash` is lowercase hex SHA-256 of the exact UTF-8 request body or `""` when empty (never `sha256("")`).
- **Fail-Closed Webhook Verification:** `verify_webhook_signature` validates `X-Webhook-Signature: t={ts},v1={hex}` over exact raw bytes using `hmac.compare_digest`, supports dual-`v1=` secret rotation, enforces the replay window (`tolerance_seconds=300` by default), and rejects missing, malformed, duplicate-`t=`, or non-positive timestamps.
- **Strict URL & Redirect Hardening:** `PaymosCredentials` and `PaymosClient` require `https://` unless `allow_insecure_http=True` is explicitly set for local/mock testing, reject embedded credentials (`user:pass@`), reject control/CRLF characters and non-root path prefixes, and disable HTTP redirect following (`follow_redirects=False`) so signed headers never leave the validated origin.
- **Safe Retries:** Idempotent `GET` requests retry on network errors, `5xx`, and `429` (honoring `Retry-After`). `POST` requests never retry on ambiguous transport errors or `5xx`; `429` is retried only on endpoints carrying an explicit caller idempotency key (`external_order_id` or `external_id`).

---

## Prefect Tasks Reference

All tasks live in `prefect_paymos.tasks` and accept `paymos_credentials: PaymosCredentials`:

| Task | Endpoint | Key Scope | Description |
|---|---|---|---|
| `create_invoice` | `POST /v1/invoices` | Payment (`pk_*`) | Create a fiat- or crypto-priced invoice with optional `products[]` |
| `get_invoice` | `GET /v1/invoices/{id}` | Payment (`pk_*`) | Fetch invoice status, payment details, and transfer list |
| `list_invoices` | `GET /v1/invoices` | Payment (`pk_*`) | List invoices with cursor pagination and filters |
| `cancel_invoice` | `POST /v1/invoices/{id}/cancel` | Payment (`pk_*`) | Cancel an invoice with a 1–500 character reason |
| `confirm_invoice_payment` | `POST /v1/invoices/{id}/confirm-payment` | Payment (`pk_*`) | Lock currency and network for Host-to-Host checkout |
| `get_balances` | `GET /v1/balances` | Payout (`rk_*`) | Retrieve unified available balances per asset |
| `create_withdrawal` | `POST /v1/withdrawals` | Payout (`rk_*`) | Create an idempotent single-recipient withdrawal (`external_order_id`) |
| `get_withdrawal` | `GET /v1/withdrawals/{id}` | Payout (`rk_*`) | Retrieve withdrawal status, fee, and `tx_hash` |
| `list_withdrawals` | `GET /v1/withdrawals` | Payout (`rk_*`) | List withdrawals with cursor pagination and filters |
| `cancel_withdrawal` | `POST /v1/withdrawals/{id}/cancel` | Payout (`rk_*`) | Cancel a pending withdrawal with a 1–500 character reason |
| `create_refund` | `POST /v1/refunds` | Payment (`pk_*`) | Create a server-calculated `full` or `overpayment` invoice refund |
| `get_refund` | `GET /v1/refunds/{id}` | Payment (`pk_*`) | Retrieve a refund by `withdrawal_id` |
| `list_refunds` | `GET /v1/refunds` | Payment (`pk_*`) | List refunds (RFC 3339 `created_from` / `created_to`) |
| `create_payment_channel` | `POST /v1/payment-channels` | Payment (`pk_*`) | Idempotently create or fetch a customer Payment Channel |
| `get_payment_channel` | `GET /v1/payment-channels/{id}` | Payment (`pk_*`) | Retrieve a Payment Channel and its provisioned addresses |
| `list_payment_channels` | `GET /v1/payment-channels` | Payment (`pk_*`) | List Payment Channels with cursor pagination |
| `block_payment_channel` | `POST /v1/payment-channels/{id}/block` | Payment (`pk_*`) | Block a Payment Channel from accepting deposits |
| `unblock_payment_channel` | `POST /v1/payment-channels/{id}/unblock` | Payment (`pk_*`) | Unblock a blocked Payment Channel |
| `list_payment_channel_deposits` | `GET /v1/payment-channel-deposits` | Payment (`pk_*`) | Read one page of the confirmed deposit cursor feed |
| `get_payment_channel_deposit` | `GET /v1/payment-channel-deposits/{id}` | Payment (`pk_*`) | Retrieve a single Payment Channel deposit |
| `get_server_time` | `GET /v1/time` | Unauthenticated | Fetch Paymos API server Unix timestamp |
| `verify_webhook_signature` | Local HMAC | Webhook (`whsec_*`) | Fail-closed timing-safe verification of `X-Webhook-Signature` |
| `construct_webhook_event` | Local HMAC | Webhook (`whsec_*`) | Verify signature and return validated event envelope |

---

## Video Walkthroughs & Documentation

Watch official walkthroughs on the [Paymos YouTube channel (`@paymos_io`)](https://www.youtube.com/@paymos_io):

- [API Quickstart — HMAC Webhooks in 10 Minutes](https://www.youtube.com/watch?v=aHQfHszuRBo)
- [Paymos Overview — Custodial Crypto Payment Gateway (1% Standard Fee)](https://www.youtube.com/watch?v=SU3B0VGn7ng)
- [Invoices vs Client Wallets (Payment Channels)](https://www.youtube.com/watch?v=surOI3UMCUg)
- [Team Roles, Whitelists & Mass Payouts](https://www.youtube.com/watch?v=WoKXBUZLeFI)
- [Refunds, Overpaid & Underpaid Invoices](https://www.youtube.com/watch?v=_zjv4i6DSo8)

Documentation & links:

- Website: [paymos.io](https://paymos.io)
- API Overview: [paymos.io/docs/overview](https://paymos.io/docs/overview)
- Server SDKs & Signing: [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)
- Webhooks Guide: [paymos.io/docs/webhooks](https://paymos.io/docs/webhooks)
- Support: `support@paymos.io`

---

## License

MIT License — Copyright (c) 2026 Paymos Labs. See [LICENSE](https://github.com/Paymos-labs/prefect-paymos/blob/main/LICENSE).
