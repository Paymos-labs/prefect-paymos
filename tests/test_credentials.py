"""Security, validation, and Prefect Block metadata tests for PaymosCredentials."""

from __future__ import annotations

import httpx
import pytest
from prefect.blocks.core import Block
from pydantic import ValidationError

from prefect_paymos import PaymosConfigurationError, PaymosCredentials


def test_block_metadata_and_schema() -> None:
    assert issubclass(PaymosCredentials, Block)
    assert PaymosCredentials._block_type_name == "Paymos Credentials"
    assert PaymosCredentials._block_type_slug == "paymos-credentials"
    assert PaymosCredentials._logo_url == (
        "https://raw.githubusercontent.com/Paymos-labs/prefect-paymos/v1.0.0/docs/images/paymos-icon.png"
    )
    assert PaymosCredentials._documentation_url == "https://paymos.io/docs/server-sdks"

    block_type = PaymosCredentials._to_block_type()
    assert PaymosCredentials.get_block_type_name() == "Paymos Credentials"
    assert PaymosCredentials.get_block_type_slug() == "paymos-credentials"
    assert block_type.name == "Paymos Credentials"
    assert block_type.slug == "paymos-credentials"
    assert str(block_type.logo_url) == (
        "https://raw.githubusercontent.com/Paymos-labs/prefect-paymos/v1.0.0/docs/images/paymos-icon.png"
    )
    assert str(block_type.documentation_url) == "https://paymos.io/docs/server-sdks"

    schema = PaymosCredentials.model_json_schema()
    props = schema["properties"]
    assert props["payment_api_secret"]["anyOf"][0]["writeOnly"] is True
    assert props["payout_api_secret"]["anyOf"][0]["writeOnly"] is True
    assert props["webhook_secret"]["anyOf"][0]["writeOnly"] is True


def test_default_base_url_and_normalization() -> None:
    creds = PaymosCredentials(base_url="https://api.paymos.io/")
    assert creds.base_url == "https://api.paymos.io"
    assert creds.timeout_seconds == 30.0
    assert creds.allow_insecure_http is False


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://api.paymos.io",
        "http://127.0.0.1:8080",
        "ftp://api.paymos.io",
        "https://user:pass@api.paymos.io",
        "https://user@api.paymos.io",
        "https://api.paymos.io/v1",
        "https://api.paymos.io?foo=bar",
        "https://api.paymos.io#frag",
        "https://api.paymos.io\r\nX-Injected: 1",
        "https://api.paymos.io\n",
        " https://api.paymos.io ",
        "https://api.paymos.io:0443",
        "https://api.paymos.io:0",
        "https://api.paymos.io:70000",
        "https://2130706433",
        "https://127.1",
        "https://127.0.1",
        "https://0177.0.0.1",
        "https://0x7f000001",
        "https://0x7f.0.0.1",
        "https://0x7f.0x0.0x0.0x1",
        "",
    ],
)
def test_rejects_invalid_or_insecure_base_url(bad_url: str) -> None:
    with pytest.raises(ValidationError):
        PaymosCredentials(base_url=bad_url)


def test_allow_insecure_http_permits_http_but_still_rejects_userinfo_and_crlf() -> None:
    creds = PaymosCredentials(base_url="http://127.0.0.1:8080/", allow_insecure_http=True)
    assert creds.base_url == "http://127.0.0.1:8080"

    for bad in (
        "http://user:pass@127.0.0.1:8080",
        "http://127.0.0.1:8080\r\nEvil: 1",
        "http://127.0.0.1:8080/v1",
        "ftp://127.0.0.1:8080",
        "http://2130706433:8080",
        "http://0177.0.0.1:8080",
        "http://0x7f000001:8080",
        "http://127.1:8080",
    ):
        with pytest.raises(ValidationError):
            PaymosCredentials(base_url=bad, allow_insecure_http=True)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"payment_api_key": "pk_bad key"},
        {"payment_api_key": "pk_bad:colon"},
        {"payment_api_key": "pk_bad\r\nkey"},
        {"payment_api_secret": "sk_bad\nsecret"},
        {"payment_api_secret": "   "},
        {"payout_api_key": "rk_bad\tkey"},
        {"payout_api_secret": "sk_bad\x00secret"},
        {"webhook_secret": "whsec_bad\r\nsecret"},
        {"webhook_secret": ""},
        {"timeout_seconds": 0},
        {"timeout_seconds": -5},
        {"timeout_seconds": float("nan")},
        {"timeout_seconds": float("inf")},
    ],
)
def test_rejects_malformed_keys_secrets_and_timeout(kwargs: dict) -> None:
    with pytest.raises(ValidationError):
        PaymosCredentials(**kwargs)


def test_fail_closed_when_payment_or_payout_credentials_missing() -> None:
    called = 0

    def fail_transport(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called += 1
        return httpx.Response(200, json={})

    # Payment-only credentials cannot call payout endpoints.
    payment_only = PaymosCredentials(
        payment_api_key="pk_test_1",
        payment_api_secret="sk_test_1",
    )
    with payment_only.get_client(transport=httpx.MockTransport(fail_transport)) as client:
        with pytest.raises(PaymosConfigurationError, match="payout_api_key"):
            client.get_balances()
        with pytest.raises(PaymosConfigurationError, match="payout_api_key"):
            client.create_withdrawal(
                destination_address="TAddr",
                network="TRC20",
                currency="USDT",
                amount="10.00",
                external_order_id="w-1",
            )
        with pytest.raises(PaymosConfigurationError, match="payout_api_key"):
            client.list_withdrawals()

    # Payout-only credentials cannot call payment endpoints.
    payout_only = PaymosCredentials(
        payout_api_key="rk_test_1",
        payout_api_secret="sk_test_2",
    )
    with payout_only.get_client(transport=httpx.MockTransport(fail_transport)) as client:
        with pytest.raises(PaymosConfigurationError, match="payment_api_key"):
            client.create_invoice(
                project_id="prj_1",
                amount="10.00",
                currency="USD",
                external_order_id="ord-1",
            )
        with pytest.raises(PaymosConfigurationError, match="payment_api_key"):
            client.list_invoices()
        with pytest.raises(PaymosConfigurationError, match="payment_api_key"):
            client.create_refund(invoice_id="inv_1", mode="full", external_order_id="ref-1")
        with pytest.raises(PaymosConfigurationError, match="payment_api_key"):
            client.create_payment_channel(project_id="prj_1", external_id="cust-1")

    # Partial pairs (key without secret, or secret without key) also fail closed with zero HTTP calls.
    half_payment = PaymosCredentials(payment_api_key="pk_test_only")
    with half_payment.get_client(transport=httpx.MockTransport(fail_transport)) as client:
        with pytest.raises(PaymosConfigurationError):
            client.get_invoice("inv_1")

    half_payout = PaymosCredentials(payout_api_secret="sk_test_only")
    with half_payout.get_client(transport=httpx.MockTransport(fail_transport)) as client:
        with pytest.raises(PaymosConfigurationError):
            client.get_balances()

    assert called == 0


def test_secret_values_are_not_exposed_in_repr() -> None:
    creds = PaymosCredentials(
        payment_api_key="pk_test_1",
        payment_api_secret="SUPER_SECRET_PAY_VALUE",
        payout_api_key="rk_test_1",
        payout_api_secret="SUPER_SECRET_PAYOUT_VALUE",
        webhook_secret="SUPER_SECRET_WHSEC_VALUE",
    )
    creds_repr = repr(creds)
    assert "SUPER_SECRET_PAY_VALUE" not in creds_repr
    assert "SUPER_SECRET_PAYOUT_VALUE" not in creds_repr
    assert "SUPER_SECRET_WHSEC_VALUE" not in creds_repr

    with creds.get_client() as client:
        client_repr = repr(client)
        assert "SUPER_SECRET_PAY_VALUE" not in client_repr
        assert "SUPER_SECRET_PAYOUT_VALUE" not in client_repr


def test_validation_errors_never_leak_plaintext_secrets() -> None:
    # 1. Invalid secret values (e.g. trailing newline / CR / NUL) must not appear in ValidationError.
    for field_name, bad_secret in (
        ("payment_api_secret", "LEAK_ME_NOT_PAY_SECRET\n"),
        ("payout_api_secret", "LEAK_ME_NOT_PAYOUT_SECRET\r"),
        ("webhook_secret", "LEAK_ME_NOT_WHSEC_SECRET\x00"),
    ):
        with pytest.raises(ValidationError) as exc_info:
            PaymosCredentials(**{field_name: bad_secret})
        needle = bad_secret.strip("\r\n\x00")
        assert needle not in str(exc_info.value)
        assert needle not in repr(exc_info.value.errors())

    # 2. Invalid base_url alongside valid secrets must not leak any secret in model_validator error.
    with pytest.raises(ValidationError) as exc_info2:
        PaymosCredentials(
            payment_api_key="pk_test_1",
            payment_api_secret="VALID_PAY_SECRET_NO_LEAK",
            payout_api_key="rk_test_1",
            payout_api_secret="VALID_PAYOUT_SECRET_NO_LEAK",
            webhook_secret="VALID_WHSEC_SECRET_NO_LEAK",
            base_url="http://insecure.example",
        )
    rendered = str(exc_info2.value) + repr(exc_info2.value.errors())
    assert "VALID_PAY_SECRET_NO_LEAK" not in rendered
    assert "VALID_PAYOUT_SECRET_NO_LEAK" not in rendered
    assert "VALID_WHSEC_SECRET_NO_LEAK" not in rendered

    # 3. model_validate and model_validate_json paths also never expose plaintext secrets.
    with pytest.raises(ValidationError) as exc_info3:
        PaymosCredentials.model_validate(
            {
                "payment_api_secret": "VALIDATE_SECRET_NO_LEAK\n",
                "webhook_secret": "VALIDATE_WHSEC_NO_LEAK",
            }
        )
    rendered3 = str(exc_info3.value) + repr(exc_info3.value.errors())
    assert "VALIDATE_SECRET_NO_LEAK" not in rendered3
    assert "VALIDATE_WHSEC_NO_LEAK" not in rendered3

    with pytest.raises(ValidationError) as exc_info4:
        PaymosCredentials.model_validate_json(
            '{"payment_api_secret": "JSON_SECRET_NO_LEAK", "base_url": "http://insecure.example"}'
        )
    rendered4 = str(exc_info4.value) + repr(exc_info4.value.errors())
    assert "JSON_SECRET_NO_LEAK" not in rendered4

