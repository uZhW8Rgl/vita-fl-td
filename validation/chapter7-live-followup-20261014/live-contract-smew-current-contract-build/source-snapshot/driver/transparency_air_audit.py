"""Independently reappraise published AIR-v2/TDX evidence in the test driver.

Inputs are the actual SCITT payload bytes and a locally selected deployment
policy. No agent verification Boolean is an input. Cryptographic primitives and
strict protocol parsers are reused from an explicitly selected VITA checkout;
the test driver executes them again, including two fresh Phala quote appraisals.
This is a publication audit, not a reconstruction of a TLS connection observed
by the original agent, and not an independently implemented cryptosystem.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib
import json
import math
import os
import re
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

_ENV_LOCK = threading.RLock()
_FILES = (
    "agent/tee_inference_client.py",
    "transport_security/attestation.py",
    "tee_inference/air/v1.py",
    "tee_inference/protocol/v1.py",
)
SCOPE = "td-recomputed-air-signature-bindings-rtmr3-deployment-policy-and-fresh-phala-quote-appraisals"
LIMITATIONS = (
    "The auditor did not observe the original TLS handshake or generate its challenge.",
    "Session quote authentication establishes the published key/challenge claims, not their original network observation.",
    "Intel quote cryptography and collateral appraisal are independently requested from the configured official Phala verifier.",
    "The verifier implementation is reused from the recorded VITA checkout; this is independent execution, not an independent implementation.",
    "Prediction correctness and semantic training-data quality are not established.",
)


class AirAuditError(ValueError):
    """Safe, stage-aware rejection; arbitrary evidence is never interpolated."""

    def __init__(self, stage, code):
        self.stage, self.code = stage, code
        super().__init__(f"AIR transparency audit {stage}: {code}")


def need(value, stage, code):
    if not value:
        raise AirAuditError(stage, code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


@contextlib.contextmanager
def checked(stage):
    try:
        yield
    except AirAuditError:
        raise
    except Exception as exc:
        # AIR errors have stable public codes. Other parser, policy, HTTP and
        # quote errors are identified by stage, without exposing remote text.
        code = getattr(exc, "code", None)
        if not isinstance(code, str) or not re.fullmatch(r"[A-Z0-9_]{1,64}", code):
            code = "VERIFICATION_REJECTED"
        raise AirAuditError(stage, code) from None


def _modules(vita_repo):
    root = Path(vita_repo).resolve()
    need(
        root.is_dir() and all((root / item).is_file() for item in _FILES),
        "configuration",
        "VITA_VERIFIER_CHECKOUT_REQUIRED",
    )
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    with checked("verifier-import"):
        client = importlib.import_module("agent.tee_inference_client")
        attestation = importlib.import_module("transport_security.attestation")
        air = importlib.import_module("tee_inference.air.v1")
        protocol = importlib.import_module("tee_inference.protocol.v1")
    for module, relative in zip((client, attestation, air, protocol), _FILES):
        need(
            Path(module.__file__).resolve() == root / relative,
            "configuration",
            "VERIFIER_MODULE_FROM_ANOTHER_CHECKOUT",
        )
    return root, client, attestation, air, protocol


def verifier_provenance(vita_repo):
    """Record the exact verifier sources, including a dirty-checkout distinction."""
    root = Path(vita_repo).resolve()
    hashes = {relative: sha((root / relative).read_bytes()) for relative in _FILES}
    commit, modified = None, None
    try:
        commit = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            text=True,
            timeout=5,
            stderr=subprocess.DEVNULL,
        ).strip()
        if not re.fullmatch(r"[0-9a-f]{40,64}", commit):
            commit = None
        status = subprocess.run(
            ["git", "-C", str(root), "diff", "--quiet", "HEAD", "--", *_FILES],
            timeout=5,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        modified = status.returncode != 0
    except (OSError, subprocess.SubprocessError):
        pass
    return {
        "commit": commit,
        "selected_sources_modified": modified,
        "source_sha256": hashes,
        "combined_sha256": sha(json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode()),
    }


def _policy(policy, attestation):
    stage = "configuration"
    need(isinstance(policy, dict), stage, "LOCAL_POLICY_REQUIRED")
    system = policy.get("expected_system")
    need(
        isinstance(system, dict) and type(system.get("chain_id")) is int and system["chain_id"] > 0,
        stage,
        "CHAIN_POLICY_REQUIRED",
    )
    for field in ("gm_storage", "device_registry"):
        value = system.get(field)
        need(
            isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]{40}", value) and int(value[2:], 16) != 0,
            stage,
            "CONTRACT_POLICY_REQUIRED",
        )
    image = policy.get("expected_image_digest")
    need(
        isinstance(image, str) and re.fullmatch(r"(?:[^\s@]+@)?sha256:[a-f0-9]{64}", image),
        stage,
        "IMMUTABLE_IMAGE_POLICY_REQUIRED",
    )
    need(
        isinstance(policy.get("expected_runtime_rpc_url"), str) and bool(policy["expected_runtime_rpc_url"]),
        stage,
        "RPC_POLICY_REQUIRED",
    )
    with checked(stage):
        origin = attestation.normalize_origin(policy.get("receiver_origin"))
    key = policy.get("receiver_sello_public_key")
    need(
        isinstance(key, str) and re.fullmatch(r"[0-9a-fA-F]{64}", key) and int(key, 16) != 0,
        stage,
        "ADMITTED_RECEIVER_KEY_REQUIRED",
    )
    allowed = policy.get("allowed_platform_measurements")
    need(isinstance(allowed, list) and 1 <= len(allowed) <= 32, stage, "PLATFORM_ALLOWLIST_REQUIRED")
    for item in allowed:
        need(
            isinstance(item, dict)
            and set(item) == {"mrtd", "rtmr0", "rtmr1", "rtmr2"}
            and all(
                isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{96}", value) for value in item.values()
            ),
            stage,
            "INVALID_PLATFORM_ALLOWLIST",
        )
    timeout = policy.get("quote_timeout_seconds", 20)
    need(
        type(timeout) in (int, float) and math.isfinite(timeout) and 0 < timeout <= 30,
        stage,
        "INVALID_QUOTE_TIMEOUT",
    )
    return {
        **policy,
        "receiver_origin": origin,
        "receiver_sello_public_key": key.lower(),
        "expected_system": {
            **system,
            "gm_storage": system["gm_storage"].lower(),
            "device_registry": system["device_registry"].lower(),
        },
        "quote_timeout_seconds": timeout,
    }


@contextlib.contextmanager
def _quote_configuration(policy, attestation):
    # The production helper reads configuration from the environment. Set only
    # public locally pinned policy, and restore it under a module-wide lock.
    # Evidence cannot select the verifier endpoint or its permitted host.
    values = {
        "RATLS_ALLOWED_PLATFORM_MEASUREMENTS": json.dumps(policy["allowed_platform_measurements"]),
        "PHALA_ATTESTATION_VERIFY_URL": attestation.DEFAULT_PHALA_VERIFY_URL,
        "PHALA_ATTESTATION_ALLOWED_HOSTS": "cloud-api.phala.com",
        "PHALA_ATTESTATION_TIMEOUT_SECONDS": str(policy["quote_timeout_seconds"]),
    }
    with _ENV_LOCK:
        previous = {key: os.environ.get(key) for key in values}
        os.environ.update(values)
        try:
            yield
        finally:
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value


def _clock(verification_time):
    now = int(time.time()) if verification_time is None else verification_time
    need(type(now) is int and now >= 0, "configuration", "INVALID_VERIFICATION_TIME")
    return now


def _deployment(value, quote, policy, client, stage):
    with checked(stage):
        events, rtmr3 = client._verify_rtmr3(value["event_log"], quote)
        system = policy["expected_system"]
        image = client._verify_app_compose(
            value["app_compose"],
            events,
            policy["expected_image_digest"],
            system["gm_storage"],
            system["device_registry"],
            system["chain_id"],
            client._normalize_runtime_rpc_url(policy["expected_runtime_rpc_url"], "local RPC policy"),
        )
    return {
        "rtmr3": rtmr3.hex(),
        "rtmr3_event_count": len(events),
        "image_reference": image,
        "app_compose_sha256": sha(value["app_compose"].encode()),
    }


def _quote(quote, reportdata, policy, attestation, stage):
    with checked(stage), _quote_configuration(policy, attestation):
        result = attestation.verify_quote_with_phala(quote, reportdata)
    need(
        isinstance(result, dict)
        and result.get("verified") is True
        and result.get("provider") == "phala"
        and result.get("quote_sha256") == sha(quote),
        stage,
        "QUOTE_APPRAISAL_NOT_BOUND",
    )
    # The helper checks both the verified quote body and byte-identical raw
    # quote retrieval. Its output is computed here, not copied from the agent.
    return {
        key: result[key]
        for key in (
            "provider",
            "endpoint",
            "verified",
            "quote_sha256",
            "provider_checksum",
            "verified_at",
            "platform_measurements",
        )
    }


def _session(raw, policy, modules, now):
    _root, client, attestation, _air, _protocol = modules
    with checked("session-decode"):
        value = attestation.decode_session_evidence(raw)
        binding = attestation.SessionBinding.from_evidence(raw)
    claims = value["claims"]
    need(claims["origin"] == policy["receiver_origin"], "session-policy", "RECEIVER_ORIGIN_MISMATCH")
    need(
        claims["sello_public_key"].hex() == policy["receiver_sello_public_key"],
        "session-policy",
        "ADMITTED_SELLO_KEY_MISMATCH",
    )
    need(
        claims["issued_at"] <= now + attestation.SESSION_CLOCK_SKEW,
        "session-time",
        "SESSION_ISSUED_IN_FUTURE",
    )
    # A service operation admitted before expiry may finish afterwards. This
    # audit does not re-admit a TLS session or claim current session liveness.
    deployment = _deployment(value, value["quote"], policy, client, "session-deployment")
    quote = _quote(
        value["quote"], attestation.session_report_data(claims), policy, attestation, "session-quote"
    )
    public = {
        "ok": True,
        "session_id": binding.session_id,
        "evidence_sha256": sha(raw),
        "receiver_origin": claims["origin"],
        "tls_spki_sha256": claims["tls_spki_sha256"].hex(),
        "air_public_key": claims["air_public_key"].hex(),
        "sello_public_key": claims["sello_public_key"].hex(),
        "challenge_sha256": sha(claims["challenge"]),
        "issued_at": claims["issued_at"],
        "expires_at": claims["expires_at"],
        "expired_at_audit_time": now >= claims["expires_at"],
        "original_tls_connection_verified": False,
        "quote_verification": quote,
        **deployment,
    }
    return binding, public


def audit_session(evidence, policy, *, vita_repo, verification_time=None):
    """Audit a published session's cryptographic claims, not an observed connection."""
    modules = _modules(vita_repo)
    local_policy = _policy(policy, modules[2])
    now = _clock(verification_time)
    _binding, result = _session(evidence, local_policy, modules, now)
    return {
        "schema_version": 1,
        "verification_scope": SCOPE,
        **result,
        "audited_at": int(time.time()),
        "verification_time": now,
        "freshness_scope": "session-lifetime-and-issued-time-consistency; original-admission-not-observed",
        "verifier_source": verifier_provenance(modules[0]),
        "limitations": list(LIMITATIONS),
    }


def audit_evidence(evidence, policy, *, vita_repo, verification_time=None):
    """Reverify actual SCITT AIR-v2 payload bytes under a local deployment policy.

    verification_time is an explicit trusted time anchor. Normal callers omit
    it and use the TD wall clock. Do not derive it from an unverified statement,
    AIR timestamp, session field, or agent-supplied metadata.
    """
    modules = _modules(vita_repo)
    root, client, attestation, air, protocol = modules
    policy = _policy(policy, attestation)
    now = _clock(verification_time)
    need(
        isinstance(evidence, bytes) and 0 < len(evidence) <= client.MAX_EVIDENCE_BYTES,
        "evidence-decode",
        "EVIDENCE_SIZE_INVALID",
    )
    expected_hash = policy.get("expected_bundle_sha256")
    if expected_hash is not None:
        need(
            isinstance(expected_hash, str)
            and re.fullmatch(r"[0-9a-f]{64}", expected_hash)
            and sha(evidence) == expected_hash,
            "evidence-binding",
            "PUBLISHED_EVIDENCE_HASH_MISMATCH",
        )
    with checked("evidence-decode"):
        bundle = client._decode_bundle(evidence)
    need(bundle[1] == 2, "evidence-decode", "AIR_V2_SESSION_EVIDENCE_REQUIRED")
    with checked("protocol-decode"):
        request = protocol.decode_request(bundle[2])
        response = protocol.decode_response(bundle[3])
        manifest = protocol.decode_manifest(bundle[9])
    model = policy.get("expected_model")
    need(
        isinstance(model, dict)
        and type(model.get("model_round")) is int
        and model["model_round"] >= 0
        and isinstance(model.get("model"), str)
        and bool(model["model"]),
        "configuration",
        "FINALIZED_MODEL_POLICY_REQUIRED",
    )
    with checked("model-policy"):
        client._verify_model_provenance(
            manifest, policy["expected_system"]["gm_storage"], policy["expected_system"]["chain_id"]
        )
    provenance = manifest[5]
    need(
        type(provenance[3]) is int
        and provenance[3] == model["model_round"]
        and provenance[4] == model["model"]
        and manifest[3] == f"round-{model['model_round']}",
        "model-policy",
        "FINALIZED_MODEL_MISMATCH",
    )
    need(
        isinstance(provenance[5], bytes) and len(provenance[5]) == 32 and provenance[5] == manifest[4][3],
        "model-policy",
        "MODEL_ARTIFACT_HASH_MISMATCH",
    )
    manifest_hash, request_hash, response_hash = (hashlib.sha256(bundle[key]).digest() for key in (9, 2, 3))
    need(request[3] == manifest_hash == response[4], "request-response-binding", "MANIFEST_HASH_MISMATCH")
    need(
        response[2] == request[2] and response[3] == request_hash,
        "request-response-binding",
        "RESPONSE_REQUEST_MISMATCH",
    )
    need(
        all(isinstance(bundle[key], bytes) for key in (4, 5, 6, 10, 11, 12)),
        "evidence-decode",
        "INVALID_BINARY_FIELDS",
    )
    session, session_result = _session(bundle[11], policy, modules, now)
    need(bundle[12] == bytes.fromhex(session.session_id), "session-binding", "SESSION_HASH_MISMATCH")
    need(bundle[5] == session.claims["air_public_key"], "session-binding", "AIR_SESSION_KEY_MISMATCH")
    need(request[5] == session.claims["challenge"], "session-binding", "SESSION_CHALLENGE_MISMATCH")
    expected_request_hash = policy.get("expected_request_sha256")
    if expected_request_hash is not None:
        need(
            expected_request_hash == request_hash.hex(),
            "request-response-binding",
            "EXTERNAL_REQUEST_HASH_MISMATCH",
        )
    with checked("air-reportdata"):
        reportdata = attestation.air_report_data(bundle[5], manifest_hash, request_hash, session)
    need(bundle[10] == reportdata, "air-reportdata", "REPORTDATA_MISMATCH")
    with checked("air-signature"):
        claims = air.verify_receipt(
            bundle[4],
            bundle[5],
            air.AirPolicy(
                expected_nonce=request[5],
                expected_model_hash=manifest_hash,
                expected_request_hash=request_hash,
                expected_response_hash=response_hash,
                expected_platform="tdx-mrtd-rtmr",
                expected_model_id=manifest[2],
                expected_security_mode="production",
                require_nonce=True,
                max_age_seconds=300,
                clock_skew_seconds=30,
            ),
            now=now,
        )
    need(
        claims[air.MODEL_VERSION] == manifest[3] and claims[air.MODEL_ID] == manifest[2],
        "air-bindings",
        "AIR_MODEL_IDENTITY_MISMATCH",
    )
    need(
        claims[air.ATTESTATION_DOC_HASH] == hashlib.sha256(bundle[6]).digest(),
        "air-bindings",
        "AIR_QUOTE_HASH_MISMATCH",
    )
    need(
        claims[air.CWT_CTI] == request[2] and claims[air.POLICY_VERSION] == "master-thesis-air-v2",
        "air-bindings",
        "AIR_REQUEST_PROFILE_MISMATCH",
    )
    need(claims[air.CWT_IAT] >= session.claims["issued_at"] - 30, "air-time", "AIR_PRECEDES_SESSION")
    need(request[6] <= (claims[air.CWT_IAT] + 30) * 1000, "air-time", "REQUEST_TIMESTAMP_AFTER_INFERENCE")
    with checked("air-measurements"):
        fields = attestation.parse_tdx_quote(bundle[6])
    for index, name in enumerate(("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")):
        need(
            claims[air.ENCLAVE_MEASUREMENTS].get(f"pcr{index}") == fields[name],
            "air-measurements",
            "AIR_SIGNED_MEASUREMENT_MISMATCH",
        )
    deployment = _deployment(
        {"event_log": bundle[7], "app_compose": bundle[8]}, bundle[6], policy, client, "inference-deployment"
    )
    quote = _quote(bundle[6], reportdata, policy, attestation, "inference-quote")
    with checked("numeric-output"):
        logits, probabilities = struct.unpack("<14d", response[5]), struct.unpack("<14d", response[6])
    need(
        all(math.isfinite(value) for value in logits + probabilities)
        and all(0 <= value <= 1 for value in probabilities),
        "numeric-output",
        "INVALID_INFERENCE_NUMBERS",
    )
    need(
        response[7] == bytes(int(value >= 0.5) for value in probabilities),
        "numeric-output",
        "DECISION_THRESHOLD_MISMATCH",
    )
    return {
        "schema_version": 1,
        "ok": True,
        "verification_scope": SCOPE,
        "audited_at": int(time.time()),
        "verification_time": now,
        "freshness_scope": "AIR-issued-time-window-at-explicit-verification-time; session-admission-not-observed",
        "bundle_sha256": sha(evidence),
        "request_sha256": request_hash.hex(),
        "response_sha256": response_hash.hex(),
        "manifest_sha256": manifest_hash.hex(),
        "air_receipt_sha256": sha(bundle[4]),
        "air_signature_verified": True,
        "air_issued_at": claims[air.CWT_IAT],
        "air_sequence": claims[air.SEQUENCE_NUMBER],
        "session": session_result,
        "inference_quote": quote,
        "deployment": deployment,
        "model_provenance": {
            "chain_id": provenance[1],
            "gm_storage": "0x" + provenance[2].hex(),
            "round": provenance[3],
            "model_cid": provenance[4],
            "model_sha256": provenance[5].hex(),
        },
        "duration_microseconds": response[8],
        "original_tls_connection_verified": False,
        "verifier_source": verifier_provenance(root),
        "limitations": list(LIMITATIONS),
    }
