"""Audit orchestration contracts; cryptographic primitives have separate real-key tests.

The verifier boundaries here return authenticated fixture bytes deliberately, so
these tests isolate whether individually valid publications belong together.
"""

import base64
import copy
import hashlib
import json
import zipfile
from types import SimpleNamespace

import cbor2
import pytest
from test_transparency_audit import logged_statement

from vita_fl_td import transparency_air_audit as air
from vita_fl_td import transparency_audit as audit
from vita_fl_td import transparency_sello_audit as sello
from vita_fl_td.cloud_agent_bridge import STEPS


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


@pytest.fixture
def run(monkeypatch, tmp_path):
    _, _, policy, _ = logged_statement()
    policy.update(
        schema_version=1,
        scitt_url="https://log.test",
        token_issuer_public_key="11" * 32,
        owner_subject="fixture-owner",
        owner_key_env="TEST_RUN_AUDIT_OWNER_KEY",
        allowed_platform_measurements=[],
        expected_runtime_rpc_url="https://runtime.test",
        trust_bootstrap="out-of-band-pinned",
        receiver_origin="https://receiver.test",
        receiver_sello_public_key="22" * 32,
    )
    monkeypatch.setenv("TEST_RUN_AUDIT_OWNER_KEY", "55" * 32)
    manifest = "a" * 64
    job_id = "b" * 32
    payload = {
        "expected_model": {"model_round": 5, "model": "bafy-fixture-model"},
        "expected_system": {
            "chain_id": 31337,
            "gm_storage": "0x" + "11" * 20,
            "device_registry": "0x" + "22" * 20,
        },
        "expected_image_digest": "sha256:" + "33" * 32,
        "rpc_url": "https://runtime.test",
        "index": None,
    }
    records, raw_by_tx, contexts, results, sessions = [], {}, {}, [], []
    air_bytes = b"individually-authenticated-AIR-fixture"

    def publication(content, evidence_type):
        tx = f"2.{len(records) + 1}"
        raw = b"SCITT-fixture:" + content
        raw_by_tx[tx] = raw
        record = {
            "transaction_id": tx,
            "evidence_type": evidence_type,
            "evidence_sha256": digest(content),
            "signed_statement_sha256": digest(b"signed:" + content),
            "transparent_statement_sha256": digest(raw),
            "_content": content,
        }
        records.append(record)
        return {key: value for key, value in record.items() if not key.startswith("_")}

    for index, (action, _) in enumerate(STEPS):
        session = cbor2.dumps(
            {"claims": {"tls_spki_sha256": bytes([index + 1]) * 32, "issued_at": 1000, "expires_at": 1300}}
        )
        sessions.append(session)
        session_publication = publication(session, "attestation-session")
        session_publication.update(session_id=digest(session))
        receipt = publication(f"authenticated-Sello-{index}".encode(), "agent-tool-receipt")
        context_id = f"encrypted-owner-context-{index}".encode()
        receipt.update(
            action=action,
            attestation_session=session_publication,
            owner_audit=publication(context_id, "sello-verification-context"),
        )
        if index == 0:
            action_input = b"{}"
            action_output = json_bytes({"ok": True, "manifest_sha256": manifest})
        elif index == 1:
            action_input = json_bytes({"index": None})
            action_output = json_bytes(
                {"ok": True, "job_id": job_id, "source_index": 7, "manifest_sha256": manifest}
            )
        else:
            action_input, action_output = json_bytes({"job_id": job_id}), air_bytes
        contexts[context_id] = {
            "authorization_token": f"private-token-{index}",
            "action_input": action_input,
            "action_output": action_output,
        }
        results.append(
            {"tool_receipt": receipt, "manifest_sha256": manifest, "job_id": job_id, "source_index": 7}
        )
    final = results[-1]
    final.update(
        sample_index=7,
        verification={
            "manifest_sha256": manifest,
            "bundle_sha256": digest(air_bytes),
            "ratls_session_id": digest(sessions[-1]),
        },
        transparency_log=publication(air_bytes, "tee-inference-receipt"),
    )
    air_result = {
        "ok": True,
        "bundle_sha256": digest(air_bytes),
        "manifest_sha256": manifest,
        "session": {"session_id": digest(sessions[-1]), "evidence_sha256": digest(sessions[-1])},
    }
    monkeypatch.setattr(audit, "receiver_policy", lambda *_: (policy, {}))
    monkeypatch.setattr(
        audit,
        "verify_statement",
        lambda raw, record, _: (
            record["_content"],
            {"scitt_inclusion_verified": True, "publisher_signature_verified": True},
        ),
    )
    monkeypatch.setattr(air, "audit_evidence", lambda *_a, **_kw: air_result)
    monkeypatch.setattr(air, "audit_session", lambda raw, *_a, **_kw: {"ok": True, "session_id": digest(raw)})
    monkeypatch.setattr(sello, "open_audit_context", lambda raw, *_a, **_kw: copy.deepcopy(contexts[raw]))
    monkeypatch.setattr(
        sello,
        "audit_envelope",
        lambda *_a, **_kw: {"status": "PASS", "checks": [{"passed": True, "status": "PASS"}]},
    )
    return SimpleNamespace(
        policy=policy,
        payload=payload,
        results=results,
        records=records,
        contexts=contexts,
        air_result=air_result,
        output=tmp_path,
        fetch=raw_by_tx.__getitem__,
    )


def invoke(run):
    return audit.audit_run(
        run.payload,
        run.results,
        run.records,
        policy=run.policy,
        vita_repo=run.output,
        output=run.output,
        fetch=run.fetch,
    )


def test_valid_associated_publications_produce_all_17_checks(run):
    result = invoke(run)
    assert result["ok"] is True
    assert len(result["checks"]) == 17
    with zipfile.ZipFile(run.output / "transparency-evidence.zip") as archive:
        archived = b"\n".join(archive.read(name) for name in archive.namelist())
    assert b"private-token-" not in archived
    assert ("55" * 32).encode() not in archived


@pytest.mark.parametrize(
    "index,changed_field,value", [(0, "manifest_sha256", "f" * 64), (1, "job_id", "e" * 32)]
)
def test_signed_setup_outputs_must_belong_to_this_model_and_job(run, index, changed_field, value):
    context = run.contexts[f"encrypted-owner-context-{index}".encode()]
    output = json.loads(context["action_output"])
    output[changed_field] = value
    context["action_output"] = json_bytes(output)
    with pytest.raises(audit.AuditError):
        invoke(run)


def test_independently_verified_air_and_final_sello_sessions_must_match(run):
    run.air_result["session"]["session_id"] = "f" * 64
    run.air_result["session"]["evidence_sha256"] = "f" * 64
    with pytest.raises(audit.AuditError):
        invoke(run)


def test_local_pin_policy_must_reject_embedded_private_cose_key(tmp_path, monkeypatch):
    _, _, policy, _ = logged_statement()
    keys = cbor2.loads(base64.b64decode(policy["scitt_keys_cbor_base64"]))
    keys[0][-4] = b"private-log-scalar-must-not-be-archived"
    raw = cbor2.dumps(keys)
    policy.update(
        schema_version=1,
        scitt_url="https://log.test",
        scitt_keys_cbor_base64=base64.b64encode(raw).decode(),
        scitt_keys_sha256=digest(raw),
        token_issuer_public_key="11" * 32,
        owner_subject="fixture-owner",
        owner_key_env="TEST_RUN_AUDIT_OWNER_KEY",
        allowed_platform_measurements=[],
        trust_bootstrap="out-of-band-pinned",
    )
    monkeypatch.setenv("TEST_RUN_AUDIT_OWNER_KEY", "55" * 32)
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(policy))
    with pytest.raises(audit.AuditError):
        audit.load_policy(path, scitt_url="https://log.test", vita_repo=tmp_path)
