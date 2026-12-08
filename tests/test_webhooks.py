"""Fail-closed webhook signature verification and rotation security tests."""

from __future__ import annotations

import hmac

import pytest

from prefect_paymos import (
    PaymosWebhookVerificationError,
    assert_valid_webhook_signature,
    build_webhook_signature_header,
    construct_webhook_event,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)

SECRET_OLD = "whsec_old_rotation_secret"
SECRET_NEW = "whsec_new_rotation_secret"
SAMPLE_BODY = (
    b'{"event_id":"evt_rot_1","event_type":"invoice.paid","version":1,'
    b'"occurred_at":1700000000,"data":{"invoice_id":"inv_rot_1"}}'
)


def test_dual_v1_secret_rotation_accepts_primary_or_secondary() -> None:
    header = build_webhook_signature_header(
        SECRET_OLD,
        1700000000,
        SAMPLE_BODY,
        secondary_secret=SECRET_NEW,
    )
    res_old = verify_webhook_signature_detailed(SAMPLE_BODY, header, SECRET_OLD, now=1700000000)
    res_new = verify_webhook_signature_detailed(SAMPLE_BODY, header, SECRET_NEW, now=1700000000)
    res_wrong = verify_webhook_signature_detailed(SAMPLE_BODY, header, "whsec_unrelated", now=1700000000)

    assert res_old.valid is True and res_old.matched_index == 0 and res_old.signature_count == 2
    assert res_new.valid is True and res_new.matched_index == 1 and res_new.signature_count == 2
    assert res_wrong.valid is False and res_wrong.reason == "signature_mismatch"


def test_replay_window_enforcement() -> None:
    header = build_webhook_signature_header(SECRET_NEW, 1700000000, SAMPLE_BODY)

    # Exact boundary +/- 300 seconds passes.
    assert verify_webhook_signature(SAMPLE_BODY, header, SECRET_NEW, tolerance_seconds=300, now=1700000300) is True
    assert verify_webhook_signature(SAMPLE_BODY, header, SECRET_NEW, tolerance_seconds=300, now=1699999700) is True

    # Outside window (+/- 301 seconds) fails closed.
    past = verify_webhook_signature_detailed(SAMPLE_BODY, header, SECRET_NEW, tolerance_seconds=300, now=1700000301)
    future = verify_webhook_signature_detailed(SAMPLE_BODY, header, SECRET_NEW, tolerance_seconds=300, now=1699999699)
    assert past.valid is False and past.reason == "timestamp_skew" and past.skew_seconds == 301
    assert future.valid is False and future.reason == "timestamp_skew" and future.skew_seconds == 301

    # Zero tolerance requires exact timestamp match.
    assert verify_webhook_signature(SAMPLE_BODY, header, SECRET_NEW, tolerance_seconds=0, now=1700000000) is True
    assert verify_webhook_signature(SAMPLE_BODY, header, SECRET_NEW, tolerance_seconds=0, now=1700000001) is False


@pytest.mark.parametrize(
    "bad_header",
    [
        None,
        "",
        "   ",
        "t=1700000000",
        "v1=" + "a" * 64,
        "t=0,v1=" + "a" * 64,
        "t=-10,v1=" + "a" * 64,
        "t=01700000000,v1=" + "a" * 64,
        "t=\u00b2,v1=" + "a" * 64,
        "t=\u0661\u0662\u0663,v1=" + "a" * 64,
        f"t={'9' * 5000},v1={'a' * 64}",
        "t=1700000000,t=1700000000,v1=" + "a" * 64,
        "t=1700000000,v1=not-hex",
        "t=1700000000,v1=" + "a" * 63,
        "t=1700000000,,v1=" + "a" * 64,
        "t=1700000000,v1=" + "a" * 64 + "\r\n",
    ],
)
def test_malformed_or_non_positive_headers_fail_closed(bad_header: str | None) -> None:
    assert verify_webhook_signature(SAMPLE_BODY, bad_header, SECRET_NEW, now=1700000000) is False
    with pytest.raises(PaymosWebhookVerificationError):
        assert_valid_webhook_signature(SAMPLE_BODY, bad_header, SECRET_NEW, now=1700000000)


def test_missing_secret_and_no_secret_leak_in_errors() -> None:
    header = build_webhook_signature_header(SECRET_NEW, 1700000000, SAMPLE_BODY)
    assert verify_webhook_signature(SAMPLE_BODY, header, None, now=1700000000) is False
    assert verify_webhook_signature(SAMPLE_BODY, header, "", now=1700000000) is False
    assert verify_webhook_signature(SAMPLE_BODY, header, "   ", now=1700000000) is False
    assert verify_webhook_signature(SAMPLE_BODY, header, "whsec_bad\n", now=1700000000) is False

    wrong_secret = "whsec_super_sensitive_wrong_secret"
    with pytest.raises(PaymosWebhookVerificationError) as exc_info:
        assert_valid_webhook_signature(SAMPLE_BODY, header, wrong_secret, now=1700000000)
    assert wrong_secret not in str(exc_info.value)
    assert exc_info.value.reason == "signature_mismatch"


def test_uses_hmac_compare_digest(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[bytes, bytes]] = []
    real_compare = hmac.compare_digest

    def spy_compare(a: bytes, b: bytes) -> bool:
        calls.append((a, b))
        return real_compare(a, b)

    monkeypatch.setattr(hmac, "compare_digest", spy_compare)
    header = build_webhook_signature_header(SECRET_OLD, 1700000000, SAMPLE_BODY, secondary_secret=SECRET_NEW)
    assert verify_webhook_signature(SAMPLE_BODY, header, SECRET_NEW, now=1700000000) is True
    # Evaluates BOTH v1 entries in constant time without short-circuiting.
    assert len(calls) == 2


def test_verifies_raw_non_utf8_bytes_without_decoding_and_rejects_bad_envelope() -> None:
    raw_binary = b"\xff\xfe\x00\x01binary-payload"
    header = build_webhook_signature_header(SECRET_NEW, 1700000000, raw_binary)
    assert verify_webhook_signature(raw_binary, header, SECRET_NEW, now=1700000000) is True
    with pytest.raises(PaymosWebhookVerificationError) as exc_info:
        construct_webhook_event(raw_binary, header, SECRET_NEW, now=1700000000)
    assert exc_info.value.reason == "invalid_payload"

    bad_envelope = b'{"event_id":"","event_type":"invoice.paid","version":1,"occurred_at":1,"data":{}}'
    bad_header = build_webhook_signature_header(SECRET_NEW, 1700000000, bad_envelope)
    with pytest.raises(PaymosWebhookVerificationError) as exc_info2:
        construct_webhook_event(bad_envelope, bad_header, SECRET_NEW, now=1700000000)
    assert exc_info2.value.reason == "invalid_payload"
