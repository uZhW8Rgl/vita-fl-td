"""Real offline signatures/HPKE with synthetic keys, never cloud evidence."""

from __future__ import annotations

import hashlib
import json
import socket
import sys
from pathlib import Path

import cbor2
import pytest

from vita_fl_td import transparency_sello_audit as audit

VITA_REPO = Path(__file__).resolve().parents[2] / "vita-fl"
sys.path.insert(0, str(VITA_REPO))

from agent_receipts.owner_audit import seal_audit_context  # noqa: E402
from agent_receipts.sello_v1 import SelloOwner, SelloReceiver, b64url_encode  # noqa: E402
from nacl.signing import SigningKey  # noqa: E402

NOW = 1800000000


@pytest.fixture(autouse=True)
def forbid_network(monkeypatch):
    def denied(*args, **kwargs):
        pytest.fail("Sello appraisal unit tests must not contact deployed services")

    monkeypatch.setattr(socket, "create_connection", denied)
    monkeypatch.setattr(socket.socket, "connect", denied)


@pytest.fixture
def material():
    def build(*, receipt_time=NOW + 1, token_time=NOW, token_options=None):
        owner = SelloOwner(
            SigningKey.generate(),
            b"o" * 32,
            {},
            subject="synthetic-owner",
            log_urls=["https://log.example"],
        )
        options = {
            "audience": "https://worker.example",
            "pop_thumbprint": b64url_encode(b"p" * 32),
            "scopes": ["run", "receipts:read"],
            "now": token_time,
            **(token_options or {}),
        }
        token = owner.token(**options)
        receiver = SelloReceiver("tee-inference", SigningKey.generate(), owner.token_issuer_public_key)
        action_input, action_output = b'{"job_id":"synthetic-only"}', b"\x00exact-binary-output\xff"
        receipt = receiver.issue(
            token,
            action_type="run",
            action_input=action_input,
            action_output=action_output,
            result_status="success",
            service_defined_fields={"attested-session-id": "a" * 64, "tls-spki-sha256": "b" * 64},
            now=receipt_time,
        )
        context = seal_audit_context(
            receipt,
            owner.hpke_public_key,
            authorization_token=token,
            action_input=action_input,
            action_output=action_output,
        )
        policy = {
            "receiver_public_key": receiver.public_key.hex(),
            "log_url": "https://log.example",
            "token_ref": hashlib.sha256(token.encode()).hexdigest(),
            "service": "tee-inference",
            "action": "run",
            "result_status": "success",
            "session_id": "a" * 64,
            "tls_spki_sha256": "b" * 64,
            "receiver_origin": "https://worker.example",
            "session_issued_at": NOW - 1,
            "session_expires_at": NOW + 300,
            "token_issuer_public_key": owner.token_issuer_public_key.hex(),
            "owner_subject": owner.subject,
        }
        return {"owner": owner, "token": token, "receipt": receipt, "context": context, "policy": policy}

    return build


def opened(sample, *, key=None):
    private = key if key is not None else sample["owner"].hpke_private_key
    context = audit.open_audit_context(
        sample["context"], private, hashlib.sha256(sample["receipt"]).hexdigest(), vita_repo=VITA_REPO
    )
    return {**context, "hpke_private_key": private}


def verify(sample, **options):
    return audit.audit_envelope(
        sample["receipt"],
        sample["policy"],
        vita_repo=VITA_REPO,
        owner_context=options.pop("owner_context", opened(sample)),
        verification_time=options.pop("verification_time", NOW + 200),
        **options,
    )


def test_complete_audit_uses_only_public_issuer_key_and_local_owner_key(material, monkeypatch):
    sample = material()
    from agent_receipts import sello_v1

    def cannot_create_signing_key(*args, **kwargs):
        pytest.fail("An auditor must not create an issuer signing key")

    monkeypatch.setattr(sello_v1, "SigningKey", cannot_create_signing_key)
    result = verify(sample)
    assert result["status"] == "PASS"
    assert all(check["passed"] for check in result["checks"])
    assert result["authorization_time_basis"] == "receiver-signed-receipt-timestamp"
    assert result["original_transport_pop_verified"] is False
    assert result["scitt_inclusion_checked_here"] is False
    assert result["input_sha256"] == hashlib.sha256(b'{"job_id":"synthetic-only"}').hexdigest()
    assert result["output_sha256"] == hashlib.sha256(b"\x00exact-binary-output\xff").hexdigest()
    assert set(result["verifier"]["source_sha256"]) == {
        "agent_receipts/sello_v1.py",
        "agent_receipts/owner_audit.py",
    }
    serialized = json.dumps(result)
    for secret in (
        sample["token"],
        sample["owner"].hpke_private_key.hex(),
        "exact-binary-output",
        "synthetic-only",
    ):
        assert secret not in serialized


def test_public_only_audit_is_partial_and_does_not_claim_decryption(material):
    sample = material()
    result = verify(sample, owner_context=None)
    assert result["status"] == "PARTIAL"
    assert result["checks"][-1]["status"] == "SKIP"
    assert "passed" not in result["checks"][-1]
    assert "input_sha256" not in result


@pytest.mark.parametrize("encoding", ["raw", "hex", "prefixed_hex", "base64url"])
def test_owner_key_local_encodings(material, encoding):
    sample = material()
    raw = sample["owner"].hpke_private_key
    key = {"raw": raw, "hex": raw.hex(), "prefixed_hex": "0x" + raw.hex(), "base64url": b64url_encode(raw)}[
        encoding
    ]
    assert verify(sample, owner_context=opened(sample, key=key))["status"] == "PASS"


@pytest.mark.parametrize(
    ("field", "value", "stage"),
    [
        ("receiver_public_key", "ff" * 32, "public-signature"),
        ("token_ref", "ff" * 32, "public-signature"),
        ("log_url", "https://other.example", "public-signature"),
        ("token_issuer_public_key", "ff" * 32, "authorization"),
        ("receiver_origin", "https://other.example", "authorization"),
        ("owner_subject", "another-owner", "authorization"),
        ("service", "other-service", "owner-receipt"),
        ("action", "other-action", "owner-receipt"),
        ("result_status", "error", "result"),
        ("session_id", "c" * 64, "session-binding"),
        ("tls_spki_sha256", "c" * 64, "session-binding"),
        ("pop_thumbprint", b64url_encode(b"q" * 32), "authorization"),
        ("input_sha256", "f" * 64, "external-io-binding"),
        ("output_sha256", "f" * 64, "external-io-binding"),
    ],
)
def test_independent_policy_bindings_are_enforced(material, field, value, stage):
    sample = material()
    sample["policy"][field] = value
    with pytest.raises(audit.SelloAuditError) as exc:
        verify(sample)
    assert exc.value.stage == stage
    assert sample["token"] not in str(exc.value)


@pytest.mark.parametrize("field", ["authorization_token", "action_input", "action_output"])
def test_original_token_and_exact_io_are_recomputed(material, field):
    sample = material()
    context = opened(sample)
    context[field] += "x" if field == "authorization_token" else b"x"
    with pytest.raises(audit.SelloAuditError, match="owner-receipt"):
        verify(sample, owner_context=context)


def test_authorization_scope_rechecked_even_if_receiver_signed_a_receipt(material):
    sample = material(token_options={"scopes": ["unrelated-action"]})
    with pytest.raises(audit.SelloAuditError, match="authorization"):
        verify(sample)


def test_jwt_verified_at_receipt_time_not_expired_audit_wallclock(material):
    sample = material()
    assert verify(sample, verification_time=NOW + 86400)["status"] == "PASS"


def test_operation_admitted_before_expiry_can_complete_afterwards(material):
    sample = material(receipt_time=NOW + 100)
    sample["policy"]["session_expires_at"] = NOW + 50
    result = verify(sample)
    assert result["status"] == "PASS"
    assert result["receipt_issued_after_session_expiry"] is True


def test_token_minted_only_after_session_expiry_is_not_proof_of_admission(material):
    sample = material(token_time=NOW + 200, receipt_time=NOW + 201)
    sample["policy"]["session_expires_at"] = NOW + 50
    with pytest.raises(audit.SelloAuditError, match="TOKEN_ISSUED_AFTER_SESSION"):
        verify(sample)


def test_receipt_cannot_precede_session(material):
    sample = material()
    sample["policy"]["session_issued_at"] = NOW + 100
    with pytest.raises(audit.SelloAuditError, match="RECEIPT_PRECEDES_SESSION"):
        verify(sample)


def test_receipt_future_timestamp_is_not_trusted_as_current_time(material):
    with pytest.raises(audit.SelloAuditError, match="RECEIPT_IN_FUTURE"):
        verify(material(), verification_time=NOW - 120)


@pytest.mark.parametrize(
    "field", ["session_issued_at", "session_expires_at", "owner_subject", "receiver_origin"]
)
def test_missing_policy_cannot_be_silently_derived_from_agent(material, field):
    sample = material()
    del sample["policy"][field]
    with pytest.raises(audit.SelloAuditError, match="configuration"):
        verify(sample)


@pytest.mark.parametrize("fault", ["wrong_owner", "changed_aad", "ciphertext", "trailing_bytes"])
def test_context_decryption_fails_safely(material, fault):
    sample = material()
    key = sample["owner"].hpke_private_key
    if fault == "wrong_owner":
        key = b"x" * 32
    else:
        value = cbor2.loads(sample["context"])
        if fault == "changed_aad":
            value[2] = b"x" * 32
        elif fault == "ciphertext":
            value[4] = value[4][:-1] + bytes([value[4][-1] ^ 1])
        sample["context"] = cbor2.dumps(value, canonical=True) + (
            b"\x00" if fault == "trailing_bytes" else b""
        )
    with pytest.raises(audit.SelloAuditError, match="owner-context") as exc:
        opened(sample, key=key)
    assert sample["token"] not in str(exc.value)
    assert key.hex() not in str(exc.value)


def test_different_imported_checkout_is_rejected(material, tmp_path):
    for file in audit._FILES:
        path = tmp_path / file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes((VITA_REPO / file).read_bytes())
    sample = material()
    with pytest.raises(audit.SelloAuditError, match="VERIFIER_MODULE_FROM_ANOTHER_CHECKOUT"):
        audit.audit_envelope(sample["receipt"], sample["policy"], vita_repo=tmp_path)
