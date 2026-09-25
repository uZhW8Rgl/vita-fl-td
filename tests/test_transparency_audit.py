"""Use actual ES256 publisher signatures and CCF-style inclusion signatures."""

import base64
import hashlib
import json
import time

import cbor2
import pytest

from vita_fl_td.transparency_audit import AuditError, load_policy, verify_statement


def digest(value):
    return hashlib.sha256(value).digest()


def logged_statement(*, corrupt_publisher=False):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from pyscitt import crypto

    publisher_key, _ = crypto.generate_keypair("ec")
    certificate = crypto.generate_cert(publisher_key)
    evidence = cbor2.dumps({1: "synthetic cryptographic fixture"})
    original = crypto.sign_statement(
        crypto.Signer(publisher_key, algorithm="ES256", x5c=[certificate]),
        evidence,
        content_type="application/cbor",
        cwt=True,
    )
    tagged = cbor2.loads(original)
    if corrupt_publisher:
        tagged.value[3] = bytes([tagged.value[3][0] ^ 1]) + tagged.value[3][1:]
        original = cbor2.dumps(tagged)
    service = ec.generate_private_key(ec.SECP256R1())
    public = service.public_key()
    kid = digest(public.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).hex().encode()
    numbers = public.public_numbers()
    keys = [
        {1: 2, 2: kid, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, "big"), -3: numbers.y.to_bytes(32, "big")}
    ]
    protected = cbor2.dumps(
        {1: -7, 4: kid, 395: 2, 15: {1: "fixture-log", 6: int(time.time())}, "ccf.v1": {"txid": "2.12"}}
    )
    leaf = [digest(b"write set"), "ce:2.11", digest(original)]
    root = digest(leaf[0] + digest(leaf[1].encode()) + leaf[2])
    signed = cbor2.dumps(["Signature1", protected, b"", root])
    r, s = decode_dss_signature(service.sign(signed, ec.ECDSA(hashes.SHA256())))
    proof = cbor2.dumps({1: leaf, 2: []})
    receipt = cbor2.dumps(
        cbor2.CBORTag(
            18, [protected, {396: {-1: [proof]}}, None, r.to_bytes(32, "big") + s.to_bytes(32, "big")]
        )
    )
    transparent = cbor2.dumps(
        cbor2.CBORTag(18, [tagged.value[0], {394: [receipt]}, tagged.value[2], tagged.value[3]])
    )
    record = {
        "transaction_id": "2.11",
        "evidence_type": "fixture",
        "evidence_sha256": digest(evidence).hex(),
        "signed_statement_sha256": digest(original).hex(),
        "transparent_statement_sha256": digest(transparent).hex(),
    }
    keybytes = cbor2.dumps(keys)
    policy = {
        "scitt_keys_cbor_base64": base64.b64encode(keybytes).decode(),
        "scitt_keys_sha256": digest(keybytes).hex(),
    }
    return transparent, record, policy, evidence


def test_real_publisher_signature_and_ccf_inclusion():
    raw, record, policy, evidence = logged_statement()
    extracted, report = verify_statement(raw, record, policy)
    assert extracted == evidence
    assert report["publisher_signature_verified"] is True
    assert report["publisher_identity_independently_pinned"] is False
    assert report["scitt_inclusion_verified"] is True
    assert report["receipts"][0]["regtxid"] == "2.11"


def test_untrusted_log_key_cannot_verify_inclusion():
    raw, record, _, _ = logged_statement()
    _, _, unrelated_policy, _ = logged_statement()
    with pytest.raises(KeyError):
        verify_statement(raw, record, unrelated_policy)


def test_included_but_invalid_publisher_signature_is_rejected():
    raw, record, policy, _ = logged_statement(corrupt_publisher=True)
    with pytest.raises(AuditError, match="publisher signature"):
        verify_statement(raw, record, policy)


def test_valid_receipt_cannot_be_relabelled_as_another_transaction():
    raw, record, policy, _ = logged_statement()
    record["transaction_id"] = "2.10"
    with pytest.raises(AuditError, match="transaction"):
        verify_statement(raw, record, policy)


def test_unprotected_extra_headers_are_not_silently_dropped():
    raw, record, policy, _ = logged_statement()
    tagged = cbor2.loads(raw)
    tagged.value[1][99] = b"unrelated"
    raw = cbor2.dumps(tagged)
    record["transparent_statement_sha256"] = digest(raw).hex()
    with pytest.raises(AuditError, match="unprotected"):
        verify_statement(raw, record, policy)


def test_local_policy_has_no_private_key_and_requires_owner_key_separately(tmp_path, monkeypatch):
    _, _, policy, _ = logged_statement()
    policy.update(
        schema_version=1,
        scitt_url="https://log.test",
        token_issuer_public_key="11" * 32,
        owner_subject="owner",
        owner_key_env="TEST_AUDIT_OWNER_KEY",
        allowed_platform_measurements=[],
        trust_bootstrap="authenticated-deployment-ui",
    )
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(policy))
    monkeypatch.delenv("TEST_AUDIT_OWNER_KEY", raising=False)
    with pytest.raises(AuditError, match="local owner"):
        load_policy(path, scitt_url="https://log.test", vita_repo=tmp_path)
    monkeypatch.setenv("TEST_AUDIT_OWNER_KEY", "22" * 32)
    result = load_policy(path, scitt_url="https://log.test", vita_repo=tmp_path)
    assert "22" * 32 not in json.dumps(result)
    with pytest.raises(AuditError, match="log differs"):
        load_policy(path, scitt_url="https://other.test", vita_repo=tmp_path)


def test_partial_audit_is_archived_without_owner_key(tmp_path, monkeypatch):
    from vita_fl_td import transparency_audit as audit

    monkeypatch.setattr(
        audit, "receiver_policy", lambda *a: (_ for _ in ()).throw(ValueError("confidential remote text"))
    )
    _, _, policy, _ = logged_statement()
    policy.update(scitt_url="https://log.test", trust_bootstrap="authenticated-deployment-ui")
    with pytest.raises(AuditError, match="policy"):
        audit.audit_run({}, [], [], policy=policy, vita_repo=tmp_path, output=tmp_path, fetch=lambda _: b"")
    report = json.loads((tmp_path / "transparency-audit.json").read_text())
    assert report["ok"] is False and report["status"] == "ERROR"
    assert "confidential" not in json.dumps(report)
    assert (tmp_path / "transparency-evidence.zip").is_file()


@pytest.mark.parametrize("trailing", [b"\x00", b"\x58"])
def test_exact_cbor_rejects_complete_and_incomplete_trailing_items(trailing):
    from vita_fl_td.transparency_audit import decode_cbor

    with pytest.raises(AuditError, match="trailing"):
        decode_cbor(cbor2.dumps({1: "first"}) + trailing)
