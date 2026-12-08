"""Prefect 3 Credentials Block for the Paymos Merchant API."""

from __future__ import annotations

import json
import math
from collections.abc import Callable, Mapping
from typing import Any, ClassVar, Optional

import httpx
from prefect.blocks.core import Block
from pydantic import ConfigDict, Field, SecretStr, field_validator, model_validator

from .client import (
    DEFAULT_BASE_DELAY_SECONDS,
    DEFAULT_MAX_RETRIES,
    DEFAULT_TIMEOUT_SECONDS,
    PAYMOS_DEFAULT_BASE_URL,
    PaymosClient,
    validate_base_url,
)
from .errors import PaymosConfigurationError
from .signing import validate_api_key, validate_api_secret

_SECRET_FIELD_NAMES = frozenset({"payment_api_secret", "payout_api_secret", "webhook_secret"})


def _mask_secret_inputs(data: Any) -> Any:
    """Pre-wrap raw string secrets in SecretStr before Pydantic validation.

    Ensures plaintext secrets are masked even inside ``ValidationError.errors()``
    ``input`` payloads when any field or model validator fails.
    """
    if isinstance(data, Mapping):
        return {
            key: (SecretStr(val) if key in _SECRET_FIELD_NAMES and isinstance(val, str) else val)
            for key, val in data.items()
        }
    return data


class PaymosCredentials(Block):
    """Prefect 3 credentials block for the Paymos Merchant API.

    Stores separate Payment (``pk_*``), Payout (``rk_*``), and Webhook
    (``whsec_*``) credentials so flows enforce Paymos's least-privilege key
    boundaries. Payment tasks fail closed unless both ``payment_api_key`` and
    ``payment_api_secret`` are configured; payout/balance tasks fail closed
    unless both ``payout_api_key`` and ``payout_api_secret`` are configured.

    Example:
        ```python
        from prefect_paymos import PaymosCredentials

        creds = PaymosCredentials(
            payment_api_key="pk_live_...",
            payment_api_secret="sk_live_...",
            payout_api_key="rk_live_...",
            payout_api_secret="sk_live_...",
            webhook_secret="whsec_live_...",
        )
        creds.save("paymos-prod", overwrite=True)
        ```
    """

    model_config = ConfigDict(hide_input_in_errors=True)

    _block_type_name: ClassVar[str] = "Paymos Credentials"
    _block_type_slug: ClassVar[str] = "paymos-credentials"
    _logo_url: ClassVar[str] = (
        "https://raw.githubusercontent.com/Paymos-labs/prefect-paymos/v1.0.0/docs/images/paymos-icon.png"
    )
    _documentation_url: ClassVar[str] = "https://paymos.io/docs/server-sdks"
    _description: ClassVar[str] = (
        "Store Paymos Payment (pk_*), Payout (rk_*), and Webhook (whsec_*) "
        "credentials for Prefect 3 flows and tasks."
    )

    payment_api_key: Optional[str] = Field(
        default=None,
        title="Payment API Key",
        description="Paymos Payment API key (pk_live_* or pk_test_*) for invoices, payment channels, deposits, and refunds.",
    )
    payment_api_secret: Optional[SecretStr] = Field(
        default=None,
        title="Payment API Secret",
        description="HMAC-SHA256 signing secret paired with payment_api_key.",
    )
    payout_api_key: Optional[str] = Field(
        default=None,
        title="Payout API Key",
        description="Paymos Payout API key (rk_live_* or rk_test_*) for balances and withdrawals.",
    )
    payout_api_secret: Optional[SecretStr] = Field(
        default=None,
        title="Payout API Secret",
        description="HMAC-SHA256 signing secret paired with payout_api_key.",
    )
    webhook_secret: Optional[SecretStr] = Field(
        default=None,
        title="Webhook Signing Secret",
        description="Paymos webhook signing secret (whsec_*) for verifying X-Webhook-Signature headers.",
    )
    base_url: str = Field(
        default=PAYMOS_DEFAULT_BASE_URL,
        title="Base URL",
        description="Paymos Merchant API base URL (https://api.paymos.io for both Sandbox and Production).",
    )
    timeout_seconds: float = Field(
        default=DEFAULT_TIMEOUT_SECONDS,
        gt=0.0,
        title="Timeout (Seconds)",
        description="HTTP request timeout in seconds.",
    )
    allow_insecure_http: bool = Field(
        default=False,
        title="Allow Insecure HTTP",
        description="Allow http:// base_url for local or mock testing only. Keep False in production.",
    )

    def __init__(self, *args: Any, **data: Any) -> None:
        super().__init__(*args, **_mask_secret_inputs(data))

    @classmethod
    def model_validate(cls, obj: Any, **kwargs: Any) -> PaymosCredentials:
        return super().model_validate(_mask_secret_inputs(obj), **kwargs)

    @classmethod
    def model_validate_json(cls, json_data: str | bytes | bytearray, **kwargs: Any) -> PaymosCredentials:
        try:
            parsed = json.loads(json_data)
        except (TypeError, ValueError):
            return super().model_validate_json(json_data, **kwargs)
        if isinstance(parsed, dict):
            return cls.model_validate(parsed, **kwargs)
        return super().model_validate_json(json_data, **kwargs)

    @field_validator("payment_api_key", "payout_api_key")
    @classmethod
    def _validate_api_keys(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return validate_api_key(value)

    @field_validator("payment_api_secret", "payout_api_secret", "webhook_secret")
    @classmethod
    def _validate_secrets(cls, value: Optional[SecretStr]) -> Optional[SecretStr]:
        if value is None:
            return None
        validate_api_secret(value.get_secret_value())
        return value

    @field_validator("timeout_seconds")
    @classmethod
    def _validate_timeout(cls, value: float) -> float:
        if isinstance(value, bool) or not math.isfinite(value) or value <= 0:
            raise ValueError("timeout_seconds must be a positive finite number.")
        return float(value)

    @model_validator(mode="after")
    def _validate_url_and_configuration(self) -> PaymosCredentials:
        try:
            self.base_url = validate_base_url(
                self.base_url,
                allow_insecure_http=self.allow_insecure_http,
            )
        except PaymosConfigurationError as exc:
            raise ValueError(str(exc)) from exc
        return self

    def get_client(
        self,
        *,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_delay_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
        transport: httpx.BaseTransport | None = None,
        http_client: httpx.Client | None = None,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> PaymosClient:
        """Return a configured :class:`~prefect_paymos.client.PaymosClient`.

        Supports context-manager usage (``with creds.get_client() as client:``)
        and explicit ``client.close()``.
        """
        return PaymosClient(
            payment_api_key=self.payment_api_key,
            payment_api_secret=(
                self.payment_api_secret.get_secret_value()
                if self.payment_api_secret is not None
                else None
            ),
            payout_api_key=self.payout_api_key,
            payout_api_secret=(
                self.payout_api_secret.get_secret_value()
                if self.payout_api_secret is not None
                else None
            ),
            base_url=self.base_url,
            timeout_seconds=self.timeout_seconds,
            allow_insecure_http=self.allow_insecure_http,
            max_retries=max_retries,
            base_delay_seconds=base_delay_seconds,
            transport=transport,
            http_client=http_client,
            clock=clock,
            sleep=sleep,
        )

    def get_webhook_secret(self) -> str:
        """Return the unwrapped webhook signing secret or raise :class:`PaymosConfigurationError`."""
        if self.webhook_secret is None:
            raise PaymosConfigurationError(
                "webhook_secret is not configured on PaymosCredentials."
            )
        return self.webhook_secret.get_secret_value()
