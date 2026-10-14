"""Reappraise logged Sello receipts using an explicitly selected VITA verifier.

The caller verifies the SCITT inclusion proof against locally pinned trust
anchors for both receipt and encrypted context. This module rechecks receiver
signatures and, with an authorized local HPKE key, original JWT and exact I/O.
Private plaintext is used in memory only and is never included in the report.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib
import json
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

_FILES = ("agent_receipts/sello_v1.py", "agent_receipts/owner_audit.py")


class SelloAuditError(ValueError):
    """Stable public rejection without including token, key, or response text."""

    def __init__(self, stage, code):
        self.stage, self.code = stage, code
        super().__init__(f"Sello transparency audit {stage}: {code}")


def _need(value, stage, code):
    if not value:
        raise SelloAuditError(stage, code)


@contextlib.contextmanager
def _checked(stage):
    try:
        yield
    except SelloAuditError:
        raise
    except Exception:
        raise SelloAuditError(stage, "VERIFICATION_REJECTED") from None


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _modules(vita_repo):
    root = Path(vita_repo).resolve()
    _need(all((root / file).is_file() for file in _FILES), "configuration", "VITA_VERIFIER_CHECKOUT_REQUIRED")
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    with _checked("verifier-import"):
        sello = importlib.import_module("agent_receipts.sello_v1")
        context = importlib.import_module("agent_receipts.owner_audit")
    for module, file in zip((sello, context), _FILES):
        _need(
            Path(module.__file__).resolve() == root / file,
            "configuration",
            "VERIFIER_MODULE_FROM_ANOTHER_CHECKOUT",
        )
    return root, sello, context


def _key(value, sello):
    with _checked("configuration"):
        if isinstance(value, str):
            text = value.strip().removeprefix("0x")
            value = (
                bytes.fromhex(text) if re.fullmatch(r"[0-9a-fA-F]{64}", text) else sello.b64url_decode(text)
            )
        _need(isinstance(value, bytes) and len(value) == 32, "configuration", "INVALID_32_BYTE_KEY")
    return value


def _provenance(root):
    hashes = {file: _sha((root / file).read_bytes()) for file in _FILES}
    commit = None
    modified = None
    try:
        commit = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            text=True,
            timeout=5,
            stderr=subprocess.DEVNULL,
        ).strip()
        if not re.fullmatch(r"[0-9a-f]{40,64}", commit):
            commit = None
        result = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain", "--", *_FILES],
            capture_output=True,
            timeout=5,
            check=False,
        )
        modified = bool(result.stdout) if result.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        pass
    return {
        "commit": commit,
        "selected_sources_modified": modified,
        "source_sha256": hashes,
        "combined_sha256": _sha(json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode()),
    }


def open_audit_context(raw, owner_private_key, expected_receipt_sha256, *, vita_repo):
    """Open authenticated owner-only context; never persist the returned plaintext."""
    _, sello, context = _modules(vita_repo)
    key = _key(owner_private_key, sello)
    with _checked("owner-context"):
        return context.open_audit_context(raw, key, expected_receipt_sha256)


def audit_envelope(raw, policy, *, vita_repo, owner_context=None, verification_time=None):
    """Return public audit facts or reject; no issuer signing key is accepted.

    ``owner_context`` contains ``authorization_token``, exact ``action_input`` /
    ``action_output`` bytes, and a locally supplied ``hpke_private_key``. Without
    it the public signature can pass, but the overall result remains PARTIAL.
    ``policy`` must be selected locally, using the separately verified session
    and registry key; agent-index hash fields are not independent policy.
    """
    root, sello, _ = _modules(vita_repo)
    _need(isinstance(policy, dict), "configuration", "LOCAL_POLICY_REQUIRED")
    _need(isinstance(raw, bytes) and bool(raw), "configuration", "RECEIPT_BYTES_REQUIRED")
    receiver_key = _key(policy.get("receiver_public_key"), sello)
    for name in ("log_url", "service", "action", "result_status", "receiver_origin"):
        _need(
            isinstance(policy.get(name), str) and bool(policy[name]), "configuration", "POLICY_FIELD_REQUIRED"
        )
    token_ref = policy.get("token_ref")
    _need(
        isinstance(token_ref, str) and re.fullmatch(r"[0-9a-fA-F]{64}", token_ref),
        "configuration",
        "TOKEN_REFERENCE_REQUIRED",
    )
    _need(policy["result_status"] in {"success", "error", "denied"}, "configuration", "INVALID_RESULT_STATUS")
    with _checked("public-signature"):
        signed = sello.verify_receipt_signature(
            raw, receiver_key, log_urls=[policy["log_url"]], token_ref=bytes.fromhex(token_ref)
        )
    checks = [{"name": "receiver_signature_and_public_bindings", "status": "PASS", "passed": True}]
    result = {
        "status": "PARTIAL",
        "receipt_sha256": _sha(raw),
        "receiver_kid": signed["kid"].hex(),
        "token_ref": signed["token_ref"].hex(),
        "log_url": signed["log_url"],
        "checks": checks,
        "verifier": _provenance(root),
        "scitt_inclusion_checked_here": False,
        "original_transport_pop_verified": False,
        "limitations": [
            "SCITT inclusion/trust anchors must be checked separately for receipt and encrypted context.",
            "Original TLS handshake and request PoP were not observed or replayed by this auditor.",
            "Verification executes the recorded production implementation independently; it is not independent cryptography.",
            "Receipt hashes establish exact byte bindings, not semantic prediction correctness.",
        ],
    }
    if owner_context is None:
        checks.append(
            {"name": "owner_authorization_and_exact_io", "status": "SKIP", "reason": "owner context absent"}
        )
        return result
    _need(isinstance(owner_context, dict), "configuration", "INVALID_OWNER_CONTEXT")
    for name in ("authorization_token", "action_input", "action_output", "hpke_private_key"):
        _need(name in owner_context, "configuration", "INCOMPLETE_OWNER_CONTEXT")
    token = owner_context["authorization_token"]
    action_input, action_output = owner_context["action_input"], owner_context["action_output"]
    _need(isinstance(token, str) and bool(token), "configuration", "TOKEN_REQUIRED")
    _need(
        isinstance(action_input, bytes) and isinstance(action_output, bytes),
        "configuration",
        "EXACT_IO_BYTES_REQUIRED",
    )
    private_key = _key(owner_context["hpke_private_key"], sello)
    issuer_key = _key(policy.get("token_issuer_public_key"), sello)
    _need(
        isinstance(policy.get("owner_subject"), str) and bool(policy["owner_subject"]),
        "configuration",
        "SUBJECT_REQUIRED",
    )
    verifier = sello.SelloVerifier(
        private_key, {policy["service"]: receiver_key}, log_urls=[policy["log_url"]]
    )
    with _checked("owner-receipt"):
        receipt = verifier.verify(
            raw,
            token,
            expected_service=policy["service"],
            expected_action=policy["action"],
            action_input=action_input,
            action_output=action_output,
        )
    with _checked("receipt-time"):
        timestamp = datetime.fromisoformat(receipt.body["timestamp"].replace("Z", "+00:00"))
        _need(
            timestamp.tzinfo is not None and timestamp.utcoffset().total_seconds() == 0,
            "receipt-time",
            "UTC_REQUIRED",
        )
        issued_at = int(timestamp.timestamp())
        now = int(time.time()) if verification_time is None else verification_time
        _need(type(now) is int and issued_at <= now + 60, "receipt-time", "RECEIPT_IN_FUTURE")
    with _checked("authorization"):
        claims = sello.verify_authorization_token(
            token,
            issuer_key,
            now=issued_at,
            expected_audience=policy.get("receiver_origin"),
            required_scope=policy["action"],
            expected_subject=policy["owner_subject"],
            expected_pop_thumbprint=policy.get("pop_thumbprint"),
        )
        _need(
            sello.b64url_decode(claims["owner_hpke_pk"]) == verifier.hpke_public_key,
            "authorization",
            "OWNER_HPKE_KEY_MISMATCH",
        )
        _need(policy["log_url"] in claims["sello_logs"], "authorization", "TOKEN_LOG_POLICY_MISMATCH")
        _need(
            receipt.body.get("agent-identifier") == _sha(receipt.token_ref + claims["sub"].encode()),
            "authorization",
            "AGENT_IDENTIFIER_MISMATCH",
        )
    _need(receipt.body.get("result-status") == policy["result_status"], "result", "RESULT_STATUS_MISMATCH")
    if policy["service"] == "tee-inference":
        for name in ("session_id", "tls_spki_sha256"):
            _need(
                isinstance(policy.get(name), str) and re.fullmatch(r"[0-9a-f]{64}", policy[name]),
                "configuration",
                "VERIFIED_SESSION_POLICY_REQUIRED",
            )
        _need(bool(policy.get("receiver_origin")), "configuration", "RECEIVER_ORIGIN_REQUIRED")
        _need(set(claims["cnf"]) == {"jkt"}, "authorization", "RATLS_POP_BINDING_REQUIRED")
        fields = receipt.body["service-defined-fields"]
        _need(
            fields.get("attested-session-id") == policy["session_id"],
            "session-binding",
            "SESSION_ID_MISMATCH",
        )
        _need(
            fields.get("tls-spki-sha256") == policy["tls_spki_sha256"], "session-binding", "TLS_KEY_MISMATCH"
        )
        start, end = policy.get("session_issued_at"), policy.get("session_expires_at")
        _need(
            type(start) is int and type(end) is int and start < end,
            "configuration",
            "SESSION_TIME_POLICY_REQUIRED",
        )
        # An admitted operation can finish after session expiry. Keep a finite
        # bound using the signed token's maximum lifetime and protocol skew;
        # the full JWT validity window was checked at receipt issuance above.
        _need(start - 30 <= issued_at, "session-binding", "RECEIPT_PRECEDES_SESSION")
        _need(
            claims["iat"] <= end + sello.MAX_CLOCK_SKEW_SECONDS,
            "session-binding",
            "TOKEN_ISSUED_AFTER_SESSION",
        )
        _need(
            issued_at <= end + sello.MAX_TOKEN_LIFETIME_SECONDS + 2 * sello.MAX_CLOCK_SKEW_SECONDS,
            "session-binding",
            "RECEIPT_BEYOND_AUTHORIZED_COMPLETION_WINDOW",
        )
        result["receipt_issued_after_session_expiry"] = issued_at > end
        checks.append({"name": "attested_session_and_tls_binding", "status": "PASS", "passed": True})
    for name, value in (("input_sha256", action_input), ("output_sha256", action_output)):
        if name in policy:
            _need(policy[name] == _sha(value), "external-io-binding", "EXPECTED_IO_HASH_MISMATCH")
    checks.extend(
        [
            {"name": "owner_authorization_at_receipt_time", "status": "PASS", "passed": True},
            {"name": "exact_request_response_and_result_binding", "status": "PASS", "passed": True},
        ]
    )
    result.update(
        {
            "status": "PASS",
            "input_sha256": _sha(action_input),
            "output_sha256": _sha(action_output),
            "service": policy["service"],
            "action": policy["action"],
            "result_status": receipt.body["result-status"],
            "receipt_timestamp": timestamp.astimezone(timezone.utc).isoformat(),
            "receipt_unix_seconds": issued_at,
            "authorization_time_basis": "receiver-signed-receipt-timestamp",
            "owner_key_matched_signed_token": True,
        }
    )
    return result
