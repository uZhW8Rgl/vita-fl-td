"""Retrieve and independently verify a run's published SCITT/AIR/Sello evidence.

Only encrypted owner context is archived. Trust anchors come from a local,
pre-run policy; receipt bodies can never choose their own trusted log or keys.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import time
import zipfile
from pathlib import Path
from types import SimpleNamespace

import cbor2

from .clients import Budget, Chain


class AuditError(ValueError):
    """A safe public audit failure, without confidential evidence or remote text."""


def need(condition, message):
    if not condition:
        raise AuditError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def decode_cbor(raw):
    stream = io.BytesIO(raw)
    decoder = cbor2.CBORDecoder(stream)
    value = decoder.decode()
    try:
        trailing = decoder.read(1)
    except cbor2.CBORDecodeEOF:
        trailing = b""
    need(not trailing, "trailing CBOR data")
    return value


def public_keyset(encoded):
    """Reject private/unknown COSE fields before any policy can be archived."""
    from pyscitt.verify import StaticTrustStore

    raw = base64.b64decode(encoded, validate=True)
    need(0 < len(raw) <= 65536, "invalid pinned keyset size")
    keys = decode_cbor(raw)
    need(isinstance(keys, list) and 1 <= len(keys) <= 32, "empty or oversized log trust store")
    kids = set()
    for key in keys:
        need(
            isinstance(key, dict) and not (set(key) - {1, 2, 3, 4, 5, -1, -2, -3}),
            "nonpublic or unsupported COSE key fields",
        )
        need(key.get(1) == 2 and {-1, -2, -3}.issubset(key), "unsupported log key type")
        kid = key.get(2)
        need(isinstance(kid, (bytes, str)) and 1 <= len(kid) <= 256, "invalid log key identifier")
        kid = kid.encode() if isinstance(kid, str) else kid
        need(kid not in kids, "duplicate log key identifier")
        kids.add(kid)
    need(len(StaticTrustStore(cose_keys=keys).trust_store_keys) == len(keys), "incomplete log trust store")
    return raw


def load_policy(path, *, scitt_url, vita_repo, require_owner=True):
    """Load public preselected trust material, never trust material from a receipt."""
    try:
        value = json.loads(Path(path).read_text())
        need(isinstance(value, dict) and value.get("schema_version") == 1, "invalid audit policy")
        need(
            set(value)
            <= {
                "schema_version",
                "scitt_url",
                "scitt_service_url",
                "scitt_keys_cbor_base64",
                "scitt_keys_sha256",
                "trust_bootstrap",
                "expected_runtime_rpc_url",
                "allowed_platform_measurements",
                "token_issuer_public_key",
                "owner_subject",
                "owner_key_env",
                "quote_timeout_seconds",
            },
            "audit policy contains unsupported fields",
        )
        need(value.get("scitt_url") == scitt_url, "log differs from preselected policy")
        keys = public_keyset(value["scitt_keys_cbor_base64"])
        need(sha(keys) == value.get("scitt_keys_sha256"), "pinned log keyset digest differs")
        need(isinstance(decode_cbor(keys), list) and bool(decode_cbor(keys)), "empty log trust store")
        need(Path(vita_repo).is_dir(), "VITA verifier checkout is required")
        need(
            isinstance(value.get("token_issuer_public_key"), str)
            and re.fullmatch(r"[0-9a-f]{64}", value["token_issuer_public_key"]),
            "token issuer public key is required",
        )
        need(isinstance(value.get("owner_subject"), str) and value["owner_subject"], "owner subject required")
        key_env = value.get("owner_key_env")
        need(
            isinstance(key_env, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key_env),
            "owner key variable required",
        )
        if require_owner:
            need(
                bool(re.fullmatch(r"[0-9a-fA-F]{64}", os.environ.get(key_env, ""))),
                "local owner decryption key is required",
            )
        need(isinstance(value.get("allowed_platform_measurements"), list), "platform allowlist required")
        need(
            value.get("trust_bootstrap")
            in {"deployment-preflight-tofu", "out-of-band-pinned", "authenticated-deployment-ui"},
            "log trust bootstrap must be recorded",
        )
        return value
    except AuditError:
        raise
    except (OSError, TypeError, ValueError, KeyError):
        raise AuditError("cannot load locally pinned audit policy") from None


def verify_statement(raw, record, policy):
    """Verify publisher signature and CCF inclusion against a pre-run key pin.

    VITA emits signed COSE with empty unprotected headers. SCITT adds only 394.
    Keep protected-header/payload/signature bytes exact when reconstructing it.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from pycose.keys.cosekey import CoseKey
    from pycose.messages import Sign1Message
    from pyscitt.verify import StaticTrustStore, verify_transparent_statement

    need(isinstance(raw, bytes) and 0 < len(raw) <= 16 * 1024 * 1024, "invalid statement size")
    need(sha(raw) == record.get("transparent_statement_sha256"), "transparent statement hash differs")
    tagged = decode_cbor(raw)
    need(isinstance(tagged, cbor2.CBORTag) and tagged.tag == 18, "statement must be COSE Sign1")
    parts = tagged.value
    need(isinstance(parts, (list, tuple)) and len(parts) == 4, "invalid COSE shape")
    protected, unprotected, payload, signature = parts
    need(all(isinstance(item, bytes) for item in (protected, payload, signature)), "invalid COSE byte fields")
    need(isinstance(unprotected, dict) and set(unprotected) == {394}, "unexpected unprotected COSE headers")
    receipts = unprotected[394]
    need(
        isinstance(receipts, (list, tuple)) and receipts and all(isinstance(r, bytes) for r in receipts),
        "missing inclusion receipts",
    )
    original = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature]))
    need(sha(original) == record.get("signed_statement_sha256"), "original signed statement hash differs")
    need(sha(payload) == record.get("evidence_sha256"), "SCITT payload hash differs")
    keyset = decode_cbor(base64.b64decode(policy["scitt_keys_cbor_base64"], validate=True))
    details = verify_transparent_statement(raw, StaticTrustStore(cose_keys=keyset), original)
    need(
        bool(details) and all(item.get("regtxid") == record["transaction_id"] for item in details),
        "SCITT inclusion transaction differs",
    )
    headers = decode_cbor(protected)
    need(isinstance(headers, dict) and 33 in headers, "publisher certificate is missing")
    chain = headers[33]
    leaf = chain[0] if isinstance(chain, (list, tuple)) else chain
    certificate = x509.load_der_x509_certificate(leaf)
    key = certificate.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    message = Sign1Message.decode(original)
    message.key = CoseKey.from_pem_public_key(key.decode())
    need(message.verify_signature(), "publisher signature rejected")
    return payload, {
        "transaction_id": record["transaction_id"],
        "evidence_type": record["evidence_type"],
        "evidence_sha256": sha(payload),
        "signed_statement_sha256": sha(original),
        "transparent_statement_sha256": sha(raw),
        "publisher_signature_verified": True,
        "publisher_identity_independently_pinned": False,
        "publisher_spki_sha256": sha(
            certificate.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        ),
        "scitt_inclusion_verified": True,
        "receipts": [{k: d.get(k) for k in ("iss", "iat", "sigtxid", "regtxid")} for d in details],
    }


def receiver_policy(payload, policy):
    """Select W0's admitted identity from the independently configured chain."""
    rpc = payload.get("rpc_url")
    need(isinstance(rpc, str) and rpc == policy.get("expected_runtime_rpc_url"), "runtime RPC policy differs")
    system = payload["expected_system"]
    chain = Chain(SimpleNamespace(rpc_url=rpc, gm_storage_address=system["gm_storage"]), Budget(90))
    try:
        identity = chain.connect()
        need(
            all(
                identity.get(k, "").lower() == v.lower() if isinstance(v, str) else identity.get(k) == v
                for k, v in system.items()
            ),
            "live chain identity differs",
        )
        block = chain.rpc("eth_blockNumber", [])
        registry = system["device_registry"]
        need(
            chain.call(registry, "runRosterFrozen()", ["bool"], block=block)[0] is True,
            "run roster is not committed",
        )
        roster = chain.call(registry, "getRunRoster()", ["address[]"], block=block)[0]
        need(bool(roster) and len(roster) == len(set(roster)), "invalid committed roster")
        admitted, receiver, key = chain.call(
            registry,
            "getSelloReceiver(address)",
            ["bool", "string", "bytes32"],
            [roster[0]],
            ["address"],
            block,
        )
        need(admitted is True and key != bytes(32), "inference receiver is not admitted")
        block_hash = chain.rpc("eth_getBlockByNumber", [block, False])["hash"]
        return {
            **policy,
            "expected_system": system,
            "expected_model": payload["expected_model"],
            "expected_image_digest": payload["expected_image_digest"],
            "receiver_origin": receiver,
            "receiver_sello_public_key": key.hex(),
        }, {
            "block": block,
            "block_hash": block_hash,
            "receiver_account": roster[0],
            "receiver_origin": receiver,
            "receiver_public_key": key.hex(),
        }
    finally:
        chain.close()


def audit_run(payload, results, records, *, policy, vita_repo, output, fetch):
    """Audit all published receipts selected by this run, retaining partial failures."""
    from .transparency_air_audit import audit_evidence, audit_session

    started = time.monotonic()
    checks, publications = [], {}
    report = {
        "schema_version": 1,
        "status": "ERROR",
        "ok": False,
        "boundary": "independent-execution-on-transparency-log-evidence",
        "checks": checks,
        "trust": {key: policy[key] for key in ("scitt_url", "scitt_keys_sha256", "trust_bootstrap")},
        "limitations": [
            "Verifier primitives are reused from the recorded VITA checkout; execution and policy selection are independent.",
            "Quote cryptography/collateral is freshly appraised by the official Phala verifier, not locally reimplemented.",
            "The original TLS handshake and challenge generation were not observed by this auditor.",
            "Log signatures prove inclusion under the pinned log key, not global completeness or absence of split views.",
            "SCITT publisher signatures are checked, but their embedded publisher certificates are not independent identity anchors.",
        ],
    }
    if policy["trust_bootstrap"] == "deployment-preflight-tofu":
        report["limitations"].append(
            "Development log keys were pinned on first use before the run; their initial distribution was not independently authenticated."
        )
    evidence_archive = {}
    local_policy = None
    safe_public_policy = False
    stage = "policy"

    def statement(metadata, evidence_type):
        nonlocal stage
        stage = "scitt:" + evidence_type
        tx = metadata.get("transaction_id")
        need(
            isinstance(tx, str) and re.fullmatch(r"[1-9][0-9]*\.[1-9][0-9]*", tx), "invalid SCITT transaction"
        )
        selected = [
            r for r in records if r.get("transaction_id") == tx and r.get("evidence_type") == evidence_type
        ]
        need(len(selected) == 1, "missing or duplicate published record")
        record = selected[0]
        if tx in publications:
            return publications[tx]
        raw = fetch(tx)
        evidence_archive[tx + ".cose"] = raw
        content, appraisal = verify_statement(raw, record, policy)
        checks.append({"name": stage + ":" + tx, "status": "PASS", "passed": True, **appraisal})
        publications[tx] = content
        return content

    try:
        public_keyset(policy["scitt_keys_cbor_base64"])
        safe_public_policy = True
        local_policy, report["receiver_policy"] = receiver_policy(payload, policy)
        from .transparency_sello_audit import audit_envelope, open_audit_context

        need(len(results) == 3, "three tool receipts required")
        final = results[-1]
        air_bytes = statement(final["transparency_log"], "tee-inference-receipt")
        stage = "air-tdx"
        air = audit_evidence(air_bytes, local_policy, vita_repo=vita_repo)
        need(air.get("ok") is True, "AIR verification is incomplete")
        checks.append({"name": stage, "status": "PASS", "passed": True, "verification": air})
        for item in results:
            receipt = item["tool_receipt"]
            action = receipt["action"]
            session_bytes = statement(receipt["attestation_session"], "attestation-session")
            stage = "session:" + action
            session = audit_session(session_bytes, local_policy, vita_repo=vita_repo)
            need(session.get("ok") is True, "session verification is incomplete")
            checks.append({"name": stage, "status": "PASS", "passed": True, "verification": session})
            envelope = statement(receipt, "agent-tool-receipt")
            context_bytes = statement(receipt.get("owner_audit", {}), "sello-verification-context")
            stage = "sello:" + action
            context = open_audit_context(
                context_bytes,
                bytes.fromhex(os.environ[policy["owner_key_env"]]),
                sha(envelope),
                vita_repo=vita_repo,
            )
            session_claims = decode_cbor(session_bytes)["claims"]
            sello_policy = {
                "receiver_public_key": local_policy["receiver_sello_public_key"],
                "log_url": policy["scitt_url"],
                "service": "tee-inference",
                "action": action,
                "result_status": "success",
                "session_id": sha(session_bytes),
                "tls_spki_sha256": session_claims["tls_spki_sha256"].hex(),
                "receiver_origin": local_policy["receiver_origin"],
                "token_ref": sha(context["authorization_token"].encode("ascii")),
                "token_issuer_public_key": policy["token_issuer_public_key"],
                "owner_subject": policy["owner_subject"],
                "session_issued_at": session_claims["issued_at"],
                "session_expires_at": session_claims["expires_at"],
            }
            owner_context = {
                **context,
                "hpke_private_key": bytes.fromhex(os.environ[policy["owner_key_env"]]),
            }
            if item is not final:
                decoded = json.loads(context["action_output"])
                need(
                    isinstance(decoded, dict) and decoded.get("ok") is True,
                    "Sello setup output is not successful",
                )
                need(
                    decoded.get("manifest_sha256") == air["manifest_sha256"] == item.get("manifest_sha256"),
                    "Sello setup output belongs to another model",
                )
                expected_input = {} if item is results[0] else {"index": None}
                need(
                    context["action_input"]
                    == json.dumps(expected_input, sort_keys=True, separators=(",", ":")).encode(),
                    "Sello setup request differs from this workflow",
                )
                if item is results[1]:
                    need(
                        decoded.get("job_id") == final["job_id"] == item.get("job_id"),
                        "Sello job output belongs to another job",
                    )
                    need(
                        type(decoded.get("source_index")) is int
                        and decoded["source_index"] == final["sample_index"] == item.get("source_index"),
                        "Sello job output belongs to another sample",
                    )
            if item is final:
                need(
                    air["session"]["session_id"] == sha(session_bytes) == air["session"]["evidence_sha256"],
                    "AIR and final Sello use different sessions",
                )
                need(
                    context["action_input"]
                    == json.dumps(
                        {"job_id": final["job_id"]}, sort_keys=True, separators=(",", ":")
                    ).encode(),
                    "final Sello request is not this inference job",
                )
                need(context["action_output"] == air_bytes, "final Sello output differs from published AIR")
            appraisal = audit_envelope(
                envelope, sello_policy, vita_repo=vita_repo, owner_context=owner_context
            )
            need(appraisal.get("status") == "PASS", "Sello owner verification is incomplete")
            need(
                all(
                    check.get("passed") is True and check.get("status") == "PASS"
                    for check in appraisal.get("checks", [])
                ),
                "Sello verification contains unverified checks",
            )
            checks.append({"name": stage, "status": "PASS", "passed": True, "verification": appraisal})
        report.update(ok=True, status="PASS")
    except Exception as exc:
        # Arbitrary decoder/network messages may contain remote data. Keep only
        # our controlled stage and a class name, with failed bytes for reappraisal.
        report["error"] = {"stage": stage, "type": type(exc).__name__}
        checks.append({"name": stage, "status": "ERROR", "passed": False})
    finally:
        report["duration_seconds"] = time.monotonic() - started
        output = Path(output)
        (output / "transparency-audit.json").write_text(json.dumps(report, indent=2) + "\n")
        with zipfile.ZipFile(output / "transparency-evidence.zip", "w", zipfile.ZIP_DEFLATED) as archive:
            for name, raw in evidence_archive.items():
                archive.writestr(name, raw)
            if safe_public_policy:
                archive.writestr("policy.json", json.dumps(policy, indent=2) + "\n")
                if local_policy is not None:
                    archive.writestr("verification-policy.json", json.dumps(local_policy, indent=2) + "\n")
            archive.writestr("audit.json", json.dumps(report, indent=2) + "\n")
    if not report["ok"]:
        raise AuditError("independent published-evidence verification failed at " + stage)
    return report
