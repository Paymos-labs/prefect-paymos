# Changelog

All notable changes to `prefect-paymos` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-08

### Added

- `PaymosCredentials` Prefect 3 `Block` (`paymos-credentials`) with separate Payment (`pk_*`), Payout (`rk_*`), and Webhook (`whsec_*`) credential fields, strict Pydantic URL/secret validation, and `get_client()` factory.
- Canonical Paymos Merchant API HMAC-SHA256 request signing (`Authorization: HMAC-SHA256 {api_key}:{signature}` and `X-Request-Timestamp`) matching the Paymos SDK conformance contract.
- Fail-closed, constant-time `verify_webhook_signature` and `construct_webhook_event` for `X-Webhook-Signature: t={ts},v1={hex}` headers with dual-`v1` secret rotation and replay-window enforcement.
- Typed `PaymosClient` backed by `httpx` covering all Paymos Merchant API `/v1/*` resources: invoices, balances, withdrawals, payment channels, payment channel deposits, refunds, sandbox simulators, and server time, with RFC 9457 Problem Details error hierarchy and safe idempotent retries.
- Idiomatic Prefect `@task` wrappers for invoices, balances, withdrawals, refunds, payment channels, deposit feeds, and webhook verification.
- Prefect 3 collection entry point (`prefect.collections`) and `py.typed` PEP 561 marker.
