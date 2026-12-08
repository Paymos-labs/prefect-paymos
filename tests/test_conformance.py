"""Verbatim Paymos SDK conformance vector tests (signing, webhooks, TON v1/v2, Problem Details, wire shapes)."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from prefect_paymos import (
    PaymosClient,
    PaymosConflictError,
    PaymosValidationError,
    authorization_header,
    build_query,
    build_api_error,
    construct_webhook_event,
    encode_path_segment,
    sha256_hex,
    sign_request,
    verify_webhook_signature,
)

# ── Verbatim vectors from plugins/sdk-conformance/contract.json ──────────────

POST_SIGNING_VECTOR = {
    "api_key": "pk_test_key",
    "api_secret": "sk_test_secret",
    "timestamp": "1700000000",
    "method": "POST",
    "path": "/v1/invoices",
    "query": "",
    "body": '{"amount":"10.00"}',
    "body_sha256": "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53",
    "signature": "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
    "authorization": "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
}

POST_EMPTY_BODY_SIGNING_VECTOR = {
    "api_key": "pk_test_key",
    "api_secret": "sk_test_secret",
    "timestamp": "1700000000",
    "method": "POST",
    "path": "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
    "query": "",
    "body": "",
    "body_sha256": "",
    "signature": "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
    "authorization": "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
}

GET_QUERY_SIGNING_VECTOR = {
    "api_key": "pk_test_key",
    "api_secret": "sk_test_secret",
    "timestamp": "1700000000",
    "method": "GET",
    "path": "/v1/invoices",
    "query": "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
    "body": "",
    "signature": "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=",
}

WEBHOOK_VECTOR = {
    "secret": "whsec_test_secret",
    "timestamp": 1700000000,
    "now": 1700000000,
    "tolerance_seconds": 300,
    "raw_body": '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}',
    "signature": "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
    "header": "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
}

TON_WEBHOOK_SECRET = "whsec_sdk_fixture"
TON_WEBHOOK_NOW = 1700000000

TON_WEBHOOK_VECTORS: list[dict[str, Any]] = [
    {
        "name": "invoice_raw",
        "event_id": "evt_invoice_raw",
        "event_type": "invoice.paid",
        "version": 1,
        "header": "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
        "raw_body": '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
        "expect": [
            (["payment", "address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["payment", "contract_address"], "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"),
            (["payment", "expected"], "10.50"),
            (["payment", "network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "withdrawal_raw",
        "event_id": "evt_withdrawal_raw",
        "event_type": "withdrawal.completed",
        "version": 1,
        "header": "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
        "raw_body": '{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        "expect": [
            (["destination_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["amount"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "refund_raw",
        "event_id": "evt_refund_raw",
        "event_type": "withdrawal.completed",
        "version": 1,
        "header": "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
        "raw_body": '{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}',
        "expect": [
            (["destination_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["first_sender"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["amount"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
            (["invoice_id"], "inv_1"),
            (["mode"], "overpayment"),
            (["external_order_id"], "refund-order-1"),
            (["is_final"], True),
            (["created_at"], 1700000000),
            (["completed_at"], 1700000000),
        ],
    },
    {
        "name": "channel_deposit_raw",
        "event_id": "evt_channel_deposit_raw",
        "event_type": "payment_channel.deposit.confirmed",
        "version": 1,
        "header": "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
        "raw_body": '{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        "expect": [
            (["contract_address"], "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"),
            (["source_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["destination_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["gross"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "invoice_friendly",
        "event_id": "evt_invoice_friendly",
        "event_type": "invoice.paid",
        "version": 1,
        "header": "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
        "raw_body": '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
        "expect": [
            (["payment", "address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["payment", "contract_address"], "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"),
            (["payment", "expected"], "10.50"),
            (["payment", "network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "withdrawal_friendly",
        "event_id": "evt_withdrawal_friendly",
        "event_type": "withdrawal.completed",
        "version": 1,
        "header": "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
        "raw_body": '{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        "expect": [
            (["destination_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["amount"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "refund_friendly",
        "event_id": "evt_refund_friendly",
        "event_type": "withdrawal.completed",
        "version": 1,
        "header": "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
        "raw_body": '{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}',
        "expect": [
            (["destination_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["first_sender"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["amount"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
            (["invoice_id"], "inv_1"),
            (["mode"], "overpayment"),
            (["external_order_id"], "refund-order-1"),
            (["is_final"], True),
            (["created_at"], 1700000000),
            (["completed_at"], 1700000000),
            (["type"], "refund"),
            (["project_id"], "prj_1"),
        ],
    },
    {
        "name": "channel_deposit_friendly",
        "event_id": "evt_channel_deposit_friendly",
        "event_type": "payment_channel.deposit.confirmed",
        "version": 1,
        "header": "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
        "raw_body": '{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        "expect": [
            (["contract_address"], "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"),
            (["source_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["destination_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["gross"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "invoice_v1",
        "event_id": "evt_invoice_v1",
        "event_type": "invoice.paid",
        "version": 1,
        "header": "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
        "raw_body": '{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
        "expect": [
            (["payment", "address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["payment", "contract_address"], "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"),
            (["payment", "expected"], "10.50"),
            (["payment", "network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "withdrawal_v1",
        "event_id": "evt_withdrawal_v1",
        "event_type": "withdrawal.completed",
        "version": 1,
        "header": "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
        "raw_body": '{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        "expect": [
            (["destination_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["amount"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "refund_v1",
        "event_id": "evt_refund_v1",
        "event_type": "withdrawal.completed",
        "version": 1,
        "header": "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
        "raw_body": '{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        "expect": [
            (["destination_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["first_sender"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["amount"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
            (["type"], "refund"),
            (["invoice_id"], "inv_1"),
        ],
    },
    {
        "name": "channel_deposit_v1",
        "event_id": "evt_channel_deposit_v1",
        "event_type": "payment_channel.deposit.confirmed",
        "version": 1,
        "header": "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
        "raw_body": '{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        "expect": [
            (["contract_address"], "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"),
            (["source_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["destination_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (["gross"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "invoice_v2",
        "event_id": "evt_invoice_v2",
        "event_type": "invoice.paid",
        "version": 2,
        "header": "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
        "raw_body": '{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
        "expect": [
            (["payment", "address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["payment", "contract_address"], "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"),
            (["payment", "expected"], "10.50"),
            (["payment", "network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "withdrawal_v2",
        "event_id": "evt_withdrawal_v2",
        "event_type": "withdrawal.completed",
        "version": 2,
        "header": "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
        "raw_body": '{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        "expect": [
            (["destination_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["amount"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
        ],
    },
    {
        "name": "refund_v2",
        "event_id": "evt_refund_v2",
        "event_type": "withdrawal.completed",
        "version": 2,
        "header": "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
        "raw_body": '{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        "expect": [
            (["destination_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["first_sender"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["amount"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
            (["type"], "refund"),
            (["invoice_id"], "inv_1"),
        ],
    },
    {
        "name": "channel_deposit_v2",
        "event_id": "evt_channel_deposit_v2",
        "event_type": "payment_channel.deposit.confirmed",
        "version": 2,
        "header": "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
        "raw_body": '{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        "expect": [
            (["contract_address"], "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"),
            (["source_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["destination_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (["gross"], "10.50"),
            (["network"], "TON"),
            (["is_test"], False),
        ],
    },
]


def test_post_signing_vector() -> None:
    v = POST_SIGNING_VECTOR
    assert sha256_hex(v["body"]) == v["body_sha256"]
    signed = sign_request(
        api_key=v["api_key"],
        api_secret=v["api_secret"],
        timestamp=v["timestamp"],
        method=v["method"],
        path=v["path"],
        query=v["query"],
        body=v["body"],
    )
    assert signed.body_hash == v["body_sha256"]
    assert signed.signature == v["signature"]
    assert signed.authorization == v["authorization"]
    assert signed.headers == {
        "Authorization": v["authorization"],
        "X-Request-Timestamp": v["timestamp"],
    }
    assert authorization_header(
        v["api_key"], v["api_secret"], v["timestamp"], v["method"], v["path"], v["query"], v["body"]
    ) == v["authorization"]


def test_post_empty_body_signing_vector() -> None:
    v = POST_EMPTY_BODY_SIGNING_VECTOR
    assert sha256_hex("") == ""
    assert sha256_hex(b"") == ""
    assert sha256_hex(None) == ""
    signed = sign_request(
        api_key=v["api_key"],
        api_secret=v["api_secret"],
        timestamp=v["timestamp"],
        method=v["method"],
        path=v["path"],
        query=v["query"],
        body=v["body"],
    )
    assert signed.body_hash == ""
    assert signed.string_to_sign.endswith("\n")
    assert signed.signature == v["signature"]
    assert signed.authorization == v["authorization"]


def test_get_query_signing_vector() -> None:
    v = GET_QUERY_SIGNING_VECTOR
    built = build_query({"status": ["paid_over", "paid"], "project_id": "prj/a", "limit": 50})
    assert built == v["query"]
    signed = sign_request(
        api_key=v["api_key"],
        api_secret=v["api_secret"],
        timestamp=v["timestamp"],
        method=v["method"],
        path=v["path"],
        query=built,
        body=v["body"],
    )
    assert signed.signature == v["signature"]
    assert encode_path_segment("inv/1 ?#") == "inv%2F1%20%3F%23"


def test_canonical_webhook_vector() -> None:
    v = WEBHOOK_VECTOR
    assert verify_webhook_signature(
        v["raw_body"],
        v["header"],
        v["secret"],
        tolerance_seconds=v["tolerance_seconds"],
        now=v["now"],
    ) is True
    event = construct_webhook_event(
        v["raw_body"],
        v["header"],
        v["secret"],
        tolerance_seconds=v["tolerance_seconds"],
        now=v["now"],
    )
    assert event["event_id"] == "evt_123"
    assert event["event_type"] == "invoice.paid"
    assert event["occurred_at"] == 1700000000
    assert event["data"]["invoice_id"] == "inv_123"

    # Duplicate t= must be rejected.
    dup_header = v["header"].replace("t=1700000000", "t=1700000000,t=1700000000")
    assert verify_webhook_signature(
        v["raw_body"],
        dup_header,
        v["secret"],
        tolerance_seconds=v["tolerance_seconds"],
        now=v["now"],
    ) is False


@pytest.mark.parametrize("vector", TON_WEBHOOK_VECTORS, ids=[v["name"] for v in TON_WEBHOOK_VECTORS])
def test_ton_webhook_conformance_vectors(vector: dict[str, Any]) -> None:
    assert len(TON_WEBHOOK_VECTORS) == 16
    assert verify_webhook_signature(
        vector["raw_body"],
        vector["header"],
        TON_WEBHOOK_SECRET,
        now=TON_WEBHOOK_NOW,
    ) is True

    event = construct_webhook_event(
        vector["raw_body"],
        vector["header"],
        TON_WEBHOOK_SECRET,
        now=TON_WEBHOOK_NOW,
    )
    assert event["event_id"] == vector["event_id"]
    assert event["event_type"] == vector["event_type"]
    assert event["version"] == vector["version"]
    assert event["occurred_at"] == TON_WEBHOOK_NOW

    for path, expected_value in vector["expect"]:
        current = event["data"]
        for key in path:
            current = current[key]
        assert current == expected_value

    # Tampering with even one trailing space must fail verification.
    assert verify_webhook_signature(
        vector["raw_body"] + " ",
        vector["header"],
        TON_WEBHOOK_SECRET,
        now=TON_WEBHOOK_NOW,
    ) is False


def test_problem_details_conformance_vectors() -> None:
    flat = {
        "type": "about:blank",
        "title": "Conflict",
        "status": 409,
        "detail": "Conflict.",
        "code": "conflict",
        "field": "client_request_id",
    }
    err_flat = build_api_error(409, json.dumps(flat))
    assert isinstance(err_flat, PaymosConflictError)
    assert err_flat.status == 409
    assert err_flat.code == "conflict"
    assert err_flat.field == "client_request_id"
    assert err_flat.detail == "Conflict."

    multi = {
        "type": "about:blank",
        "title": "Bad Request",
        "status": 400,
        "detail": "Validation failed.",
        "code": "validation_failed",
        "errors": [{"code": "field_required", "field": "address", "message": "Required."}],
    }
    err_multi = build_api_error(400, json.dumps(multi))
    assert isinstance(err_multi, PaymosValidationError)
    assert err_multi.code == "validation_failed"
    assert err_multi.field is None
    assert err_multi.errors == ({"code": "field_required", "field": "address", "message": "Required."},)


def test_invoice_products_wire_conformance() -> None:
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(201, json={"invoice_id": "inv_prod_1", "status": "awaiting_client"})

    with PaymosClient(
        payment_api_key="pk_test_key",
        payment_api_secret="sk_test_secret",
        transport=httpx.MockTransport(handler),
        max_retries=0,
        clock=lambda: 1700000000,
    ) as client:
        client.create_invoice(
            project_id="prj_1",
            amount="59.00",
            currency="USD",
            external_order_id="order-product-multi",
            products=[
                {
                    "title": "Studio Pro",
                    "description": "One-month access",
                    "quantity": 2,
                    "unit_amount": "24.50",
                },
                {
                    "title": "Priority Support",
                    "description": None,
                    "quantity": 1,
                    "unit_amount": "12.00",
                },
            ],
        )

    assert captured[0] == {
        "project_id": "prj_1",
        "amount": "59.00",
        "currency": "USD",
        "external_order_id": "order-product-multi",
        "products": [
            {
                "title": "Studio Pro",
                "description": "One-month access",
                "quantity": 2,
                "unit_amount": "24.50",
            },
            {
                "title": "Priority Support",
                "quantity": 1,
                "unit_amount": "12.00",
            },
        ],
    }
