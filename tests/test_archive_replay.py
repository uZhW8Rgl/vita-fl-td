"""Real CCF, publisher, AIR, Sello and HPKE signatures; synthetic DCAP boundary."""

import base64
import hashlib
import json
import zipfile
from pathlib import Path

import cbor2
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from nacl.signing import SigningKey
from pyscitt import crypto
from test_transparency_air_audit import VITA_REPO, fixture, sut_air_bundle  # noqa: F401

from vita_fl_td import archive_replay as replay
from vita_fl_td.transparency_audit import AuditError


def sha(raw):
    return hashlib.sha256(raw).digest()


@pytest.fixture
def exported(fixture, tmp_path, monkeypatch):  # noqa: F811
    from agent_receipts.owner_audit import seal_audit_context
    from agent_receipts.sello_v1 import SelloOwner, SelloReceiver, b64url_encode
    from tee_inference.protocol.v1 import encode_deterministic

    owner = SelloOwner(
        SigningKey.generate(), b"o" * 32, {}, subject="archive-test-owner", log_urls=["https://log.example"]
    )
    receiver = SelloReceiver("tee-inference", SigningKey.generate(), owner.token_issuer_public_key)
    f = fixture.sut
    f.manager.sello_public_key = receiver.public_key
    sessions = [
        f.manager.require_session(sha(f.manager.create_session(bytes([i]) * 32)).hex()) for i in range(3)
    ]
    request = cbor2.loads(f.request)
    request[5] = sessions[-1].claims["challenge"]
    request[6] = sessions[-1].claims["issued_at"] * 1000
    request = encode_deterministic(request)
    response = cbor2.loads(f.response)
    response[3] = sha(request)
    air = f.emitter.emit(request, encode_deterministic(response), session=sessions[-1])
    now = cbor2.loads(cbor2.loads(air)[4]).value[2]
    now = cbor2.loads(now)[6]  # signed CWT iat
    local = {**fixture.policy, "receiver_sello_public_key": receiver.public_key.hex()}
    manifest = sha(cbor2.loads(air)[9]).hex()
    log = ec.generate_private_key(ec.SECP256R1())
    public = log.public_key()
    kid = sha(public.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).hex().encode()
    nums = public.public_numbers()
    keys = cbor2.dumps(
        [{1: 2, 2: kid, 3: -7, -1: 1, -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")}]
    )
    policy = {
        "schema_version": 1,
        "scitt_url": "https://log.example",
        "scitt_keys_cbor_base64": base64.b64encode(keys).decode(),
        "scitt_keys_sha256": sha(keys).hex(),
        "trust_bootstrap": "out-of-band-pinned",
        "owner_key_env": "TEST_REPLAY_OWNER_KEY",
        "owner_subject": owner.subject,
        "token_issuer_public_key": owner.token_issuer_public_key.hex(),
        "allowed_platform_measurements": local["allowed_platform_measurements"],
        "expected_runtime_rpc_url": local["expected_runtime_rpc_url"],
    }
    publisher, _ = crypto.generate_keypair("ec")
    certificate = crypto.generate_cert(publisher)
    files, checks = {}, []

    def include(payload, kind):
        tx = f"2.{len(files) + 1}"
        original = crypto.sign_statement(
            crypto.Signer(publisher, algorithm="ES256", x5c=[certificate]),
            payload,
            content_type="application/cbor",
            cwt=True,
        )
        tagged = cbor2.loads(original)
        protected = cbor2.dumps(
            {1: -7, 4: kid, 395: 2, 15: {1: "fixture-log", 6: now}, "ccf.v1": {"txid": "3.1"}}
        )
        leaf = [sha(b"write set"), "ce:" + tx, sha(original)]
        root = sha(leaf[0] + sha(leaf[1].encode()) + leaf[2])
        r, s = decode_dss_signature(
            log.sign(cbor2.dumps(["Signature1", protected, b"", root]), ec.ECDSA(hashes.SHA256()))
        )
        receipt = cbor2.dumps(
            cbor2.CBORTag(
                18,
                [
                    protected,
                    {396: {-1: [cbor2.dumps({1: leaf, 2: []})]}},
                    None,
                    r.to_bytes(32, "big") + s.to_bytes(32, "big"),
                ],
            )
        )
        raw = cbor2.dumps(cbor2.CBORTag(18, [tagged.value[0], {394: [receipt]}, payload, tagged.value[3]]))
        files[tx + ".cose"] = raw
        checks.append(
            {
                "name": "scitt:" + kind + ":" + tx,
                "transaction_id": tx,
                "evidence_type": kind,
                "evidence_sha256": sha(payload).hex(),
                "signed_statement_sha256": sha(original).hex(),
                "transparent_statement_sha256": sha(raw).hex(),
            }
        )

    include(air, "tee-inference-receipt")
    actions = [
        "fetch_latest_verified_tee_model_bundle",
        "generate_random_tee_chestmnist_image",
        "run_and_verify_tee_inference",
    ]
    for i, action in enumerate(actions):
        session = sessions[i]
        include(session.evidence, "attestation-session")
        token = owner.token(
            audience=local["receiver_origin"],
            scopes=[action],
            now=now,
            pop_thumbprint=b64url_encode(b"p" * 32),
        )
        inputs = [b"{}", b'{"index":null}', b'{"job_id":"test-job"}']
        outputs = [
            json.dumps({"ok": True, "manifest_sha256": manifest}).encode(),
            json.dumps({"ok": True, "manifest_sha256": manifest, "job_id": "test-job"}).encode(),
            air,
        ]
        receipt = receiver.issue(
            token,
            action_type=action,
            action_input=inputs[i],
            action_output=outputs[i],
            result_status="success",
            now=now,
            service_defined_fields={
                "attested-session-id": session.session_id,
                "tls-spki-sha256": session.claims["tls_spki_sha256"].hex(),
            },
        )
        include(receipt, "agent-tool-receipt")
        include(
            seal_audit_context(
                receipt,
                owner.hpke_public_key,
                authorization_token=token,
                action_input=inputs[i],
                action_output=outputs[i],
            ),
            "sello-verification-context",
        )
        checks.extend(
            [
                {"name": "session:" + action, "verification": {"session_id": session.session_id}},
                {"name": "sello:" + action, "verification": {"receipt_sha256": sha(receipt).hex()}},
            ]
        )
    files.update(
        {
            "audit.json": json.dumps({"checks": checks}).encode(),
            "policy.json": json.dumps(policy).encode(),
            "verification-policy.json": json.dumps(local).encode(),
        }
    )
    policy_path = tmp_path / "pinned.json"
    policy_path.write_text(json.dumps(policy))
    Path(str(policy_path) + ".receiver.json").write_text(json.dumps(local))
    archive = tmp_path / "evidence.zip"

    def write():
        with zipfile.ZipFile(archive, "w") as z:
            for name, content in files.items():
                z.writestr(name, content)

    write()
    monkeypatch.setenv("TEST_REPLAY_OWNER_KEY", owner.hpke_private_key.hex())
    return archive, policy_path, owner, files, write


def test_complete_export_replays_owner_and_public_without_runtime_or_log(exported):
    archive, policy, owner, _, _ = exported
    result = replay.replay(archive, policy, vita_repo=VITA_REPO, owner=True, trust_log_time=True)
    assert result["status"] == "PASS" and result["statement_count"] == 10
    assert len(result["sello"]) == 3
    assert result["historical_time_source"] == "verified-pinned-log-receipt"
    assert owner.hpke_private_key.hex() not in json.dumps(result)
    assert "test-job" not in json.dumps(result)


def test_public_replay_does_not_require_owner_capability(exported, monkeypatch):
    archive, policy, _, _, _ = exported
    monkeypatch.delenv("TEST_REPLAY_OWNER_KEY")
    report = replay.replay(archive, policy, vita_repo=VITA_REPO, trust_log_time=True)
    assert report["ok"] and report["status"] == "PARTIAL" and report["owner_checked"] is False
    assert all(r["status"] == "PARTIAL" for r in report["sello"])
    with pytest.raises(AuditError, match="owner decryption key"):
        replay.replay(archive, policy, vita_repo=VITA_REPO, owner=True)


@pytest.mark.parametrize(
    "fault,error,match",
    [
        ("signature", AuditError, "transparent statement hash differs"),
        ("missing", KeyError, "2.1.cose"),
        ("local_receiver", ValueError, "receiver policy differs"),
        ("log_key", AuditError, "keyset digest differs"),
        ("wrong_owner", ValueError, "owner-context"),
    ],
)
def test_export_corruption_and_changed_local_pins_fail_closed(exported, monkeypatch, fault, error, match):
    archive, policy_path, _, files, write = exported
    if fault == "signature":
        name = next(n for n in files if n.endswith(".cose"))
        raw = cbor2.loads(files[name])
        raw.value[3] = bytes([raw.value[3][0] ^ 1]) + raw.value[3][1:]
        files[name] = cbor2.dumps(raw)
    elif fault == "missing":
        files.pop(next(n for n in files if n.endswith(".cose")))
    elif fault == "local_receiver":
        Path(str(policy_path) + ".receiver.json").write_text("{}")
    elif fault == "log_key":
        policy = json.loads(policy_path.read_text())
        policy["scitt_keys_sha256"] = "ff" * 32
        policy_path.write_text(json.dumps(policy))
    else:
        monkeypatch.setenv("TEST_REPLAY_OWNER_KEY", "ff" * 32)
    write()
    with pytest.raises(error, match=match):
        replay.replay(archive, policy_path, vita_repo=VITA_REPO, owner=True, trust_log_time=True)


def test_replay_uses_public_log_url_when_service_identity_differs(exported):
    archive, policy_path, _, _, _ = exported
    policy = json.loads(policy_path.read_text())
    policy["scitt_service_url"] = "https://internal-log.example"
    policy_path.write_text(json.dumps(policy))
    for owner in (False, True):
        result = replay.replay(archive, policy_path, vita_repo=VITA_REPO, owner=owner, trust_log_time=True)
        assert result["ok"]
        assert result["owner_checked"] is owner


def test_duplicate_zip_names_are_rejected(tmp_path):
    path = tmp_path / "duplicates.zip"
    with pytest.warns(UserWarning), zipfile.ZipFile(path, "w") as z:
        z.writestr("audit.json", "{}")
        z.writestr("audit.json", "{}")
    with pytest.raises(ValueError, match="duplicate"):
        replay.read_archive(path)


def test_historical_freshness_requires_a_verified_log_clock_opt_in(exported, monkeypatch):
    from vita_fl_td import transparency_air_audit as air_audit

    archive, policy, _, files, _ = exported
    statement = cbor2.loads(files["2.1.cose"])
    bundle = cbor2.loads(statement.value[2])
    signed_time = cbor2.loads(cbor2.loads(bundle[4]).value[2])[6]
    monkeypatch.setattr(air_audit.time, "time", lambda: signed_time + 3600)
    with pytest.raises(air_audit.AirAuditError, match="TIMESTAMP_STALE"):
        replay.replay(archive, policy, vita_repo=VITA_REPO)
    assert replay.replay(archive, policy, vita_repo=VITA_REPO, trust_log_time=True)["ok"]
