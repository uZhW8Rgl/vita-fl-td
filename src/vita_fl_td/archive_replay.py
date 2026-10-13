"""Reverify exported statements without contacting the VITA runtime or log.

Hardware quotes still receive fresh online Phala appraisal. Historical time is
selected from a cryptographically verified inclusion receipt only when local
policy explicitly trusts the pinned log clock; AIR's own iat is never an anchor.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import zipfile
from collections import Counter
from pathlib import Path

from .transparency_air_audit import audit_evidence, audit_session
from .transparency_audit import decode_cbor, load_policy, verify_statement
from .transparency_sello_audit import audit_envelope, open_audit_context

LIMIT_BYTES = 64 * 1024 * 1024


def read_archive(path):
    with zipfile.ZipFile(path) as outer:
        entries = outer.infolist()
        if (
            len({i.filename for i in entries}) != len(entries)
            or sum(i.file_size for i in entries) > LIMIT_BYTES
        ):
            raise ValueError("archive size/duplicate-entry limit")
        if "transparency-evidence.zip" in outer.namelist():
            payload = outer.read("transparency-evidence.zip")
            nested = zipfile.ZipFile(io.BytesIO(payload))
        else:
            nested = outer
        files = nested.infolist()
        if len({i.filename for i in files}) != len(files) or sum(i.file_size for i in files) > LIMIT_BYTES:
            raise ValueError("evidence archive size/duplicate-entry limit")
        # Read by exact names, never extract supplied paths onto the filesystem.
        archive = {i.filename: nested.read(i.filename) for i in files if not i.is_dir()}
        if "audit.json" not in archive:
            raise ValueError("audit index required")
        report = json.loads(archive["audit.json"])
        if nested is not outer:
            nested.close()
    return archive, report


def replay(path, policy_file, *, vita_repo, owner=False, trust_log_time=False):
    archive, previous = read_archive(path)
    embedded_policy = json.loads(archive["policy.json"])
    # Authentication material is supplied externally. Embedded copies only
    # identify what was used, never replace the local pins.
    policy = load_policy(
        policy_file, scitt_url=embedded_policy["scitt_url"], vita_repo=vita_repo, require_owner=owner
    )
    if policy["scitt_keys_sha256"] != embedded_policy["scitt_keys_sha256"]:
        raise ValueError("historical log keyset differs from local policy")
    local = json.loads(archive["verification-policy.json"])
    for field in ["allowed_platform_measurements", "expected_runtime_rpc_url"]:
        if local[field] != policy[field]:
            raise ValueError("historical workload references differ from local policy")
    # Also pin the full receiver/deployment/model context independently.
    local_receiver = json.loads(Path(str(policy_file) + ".receiver.json").read_text())
    if local_receiver != local:
        raise ValueError("historical receiver policy differs from local pin")
    contents, statements = {}, {}
    for check in previous.get("checks", []):
        if not check.get("name", "").startswith("scitt:"):
            continue
        tx = check["transaction_id"]
        if tx in contents:
            raise ValueError("duplicate statement in audit index")
        payload, verified = verify_statement(archive[tx + ".cose"], check, policy)
        contents[tx] = payload
        statements[tx] = verified
    if len(contents) != 10:
        raise ValueError("complete ten-statement workflow required")
    if Counter(v["evidence_type"] for v in statements.values()) != {
        "tee-inference-receipt": 1,
        "attestation-session": 3,
        "agent-tool-receipt": 3,
        "sello-verification-context": 3,
    }:
        raise ValueError("complete workflow statement types required")
    air_tx = next(tx for tx, v in statements.items() if v["evidence_type"] == "tee-inference-receipt")

    def clock(tx):
        if not trust_log_time:
            return None
        values = {r["iat"] for r in statements[tx]["receipts"] if type(r.get("iat")) is int}
        if len(values) != 1:
            raise ValueError("unique authenticated log time required")
        return next(iter(values))

    air = audit_evidence(contents[air_tx], local, vita_repo=vita_repo, verification_time=clock(air_tx))
    sessions = {}
    for tx, v in statements.items():
        if v["evidence_type"] == "attestation-session":
            sessions[hashlib.sha256(contents[tx]).hexdigest()] = audit_session(
                contents[tx], local, vita_repo=vita_repo, verification_time=clock(tx)
            )
    owner_key = None
    if owner:
        value = os.environ.get(policy["owner_key_env"], "")
        if not value:
            raise ValueError("owner capability required for owner replay")
        owner_key = bytes.fromhex(value)
    contexts = {}
    for tx, v in statements.items():
        if v["evidence_type"] == "sello-verification-context":
            # The encrypted context includes the public receipt hash used as AAD.
            context = decode_cbor(contents[tx])
            contexts[context[2].hex()] = (tx, contents[tx])
    checks, owner_outputs, actions = [], {}, set()
    for tx, v in statements.items():
        if v["evidence_type"] != "agent-tool-receipt":
            continue
        raw = contents[tx]
        digest = hashlib.sha256(raw).hexdigest()
        match = contexts.get(digest)
        if match is None:
            raise ValueError("receipt owner context missing")
        owner_context = None
        if owner:
            owner_context = open_audit_context(match[1], owner_key, digest, vita_repo=vita_repo)
            owner_context["hpke_private_key"] = owner_key
        # Original successful audit records bind action to receiver/session policy.
        historical = next(
            c
            for c in previous["checks"]
            if c.get("name", "").startswith("sello:") and c["verification"].get("receipt_sha256") == digest
        )
        action = historical["name"].split(":", 1)[1]
        if action in actions or action not in {
            "fetch_latest_verified_tee_model_bundle",
            "generate_random_tee_chestmnist_image",
            "run_and_verify_tee_inference",
        }:
            raise ValueError("unique expected workflow action required")
        actions.add(action)
        sesscheck = next(c for c in previous["checks"] if c["name"] == "session:" + action)
        session_id = sesscheck["verification"]["session_id"]
        session = sessions[session_id]
        if action == "run_and_verify_tee_inference" and session_id != air["session"]["session_id"]:
            raise ValueError("final receipt and AIR use different sessions")
        receipt = decode_cbor(raw)
        if hasattr(receipt, "value"):
            receipt = receipt.value
        protected = decode_cbor(receipt[0])
        token_ref = protected[-70001].hex()
        if owner_context is not None:
            if hashlib.sha256(owner_context["authorization_token"].encode()).hexdigest() != token_ref:
                raise ValueError("owner context belongs to another token")
            if action == "run_and_verify_tee_inference":
                if owner_context["action_output"] != contents[air_tx]:
                    raise ValueError("final owner interaction differs from published inference")
                owner_outputs[action] = json.loads(owner_context["action_input"])
            else:
                decoded = json.loads(owner_context["action_output"])
                if decoded.get("ok") is not True or decoded.get("manifest_sha256") != air["manifest_sha256"]:
                    raise ValueError("owner tool output uses another model")
                expected_input = (
                    b"{}" if action == "fetch_latest_verified_tee_model_bundle" else b'{"index":null}'
                )
                if owner_context["action_input"] != expected_input:
                    raise ValueError("owner setup input differs from the workflow")
                owner_outputs[action] = decoded
        selo = {
            "service": "tee-inference",
            "action": action,
            "result_status": "success",
            "receiver_public_key": local["receiver_sello_public_key"],
            "receiver_origin": local["receiver_origin"],
            "token_issuer_public_key": policy["token_issuer_public_key"],
            "owner_subject": policy["owner_subject"],
            # Sello tokens and receipt headers bind the public log endpoint.
            # The log service's internal identity may use a different URL.
            "log_url": policy["scitt_url"],
            "session_id": session_id,
            "tls_spki_sha256": session["tls_spki_sha256"],
            "session_issued_at": session["issued_at"],
            "session_expires_at": session["expires_at"],
            "token_ref": token_ref,
        }
        result = audit_envelope(
            raw, selo, vita_repo=vita_repo, owner_context=owner_context, verification_time=clock(tx)
        )
        checks.append(result)
    if owner:
        created = owner_outputs["generate_random_tee_chestmnist_image"].get("job_id")
        if not isinstance(created, str) or owner_outputs["run_and_verify_tee_inference"] != {
            "job_id": created
        }:
            raise ValueError("final inference input differs from the created job")
    return {
        "schema_version": 1,
        "ok": True,
        "status": "PASS" if owner else "PARTIAL",
        "boundary": "archived-exact-statements-with-local-key-policy-and-fresh-online-quote-appraisal",
        "statement_count": len(statements),
        "air": air,
        "sessions": list(sessions.values()),
        "sello": checks,
        "historical_time_source": "verified-pinned-log-receipt"
        if trust_log_time
        else "auditor-current-clock",
        "owner_checked": owner,
        "limitations": [
            "No reconstruction of the original TLS handshake or request-PoP consumption.",
            "Phala appraisal is online; log/publisher identity and clock assumptions remain explicit.",
        ],
    }
