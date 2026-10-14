"""Closed control of a dedicated measured receiver test image over attested TLS."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from pathlib import Path
from types import SimpleNamespace

from .clients import Budget, Chain


def command(configuration, operation, *, challenge=None):
    from agent.evaluation_transport import _connection
    from agent.tee_inference_client import _verify_app_compose, _verify_rtmr3
    from transport_security.attestation import verify_quote_with_phala, verify_session_evidence
    from transport_security.ratls_client import verify_deployment

    challenge = challenge or secrets.token_hex(32)
    chain = Chain(
        SimpleNamespace(rpc_url=configuration["rpc_url"], gm_storage_address=configuration["gm_storage"]),
        Budget(60),
    )
    try:
        authorized, origin, key = chain.call(
            configuration["registry"],
            "getSelloReceiver(address)",
            ["bool", "string", "bytes32"],
            [configuration["participant"]],
            ["address"],
        )
    finally:
        chain.close()
    if not authorized:
        raise ValueError("Receiver is not admitted")
    os.environ.update(
        EXPECTED_GM_STORAGE_ADDRESS=configuration["gm_storage"],
        EXPECTED_DEVICE_REGISTRY_ADDRESS=configuration["registry"],
        EXPECTED_CHAIN_ID=str(configuration["chain_id"]),
        EXPECTED_RUNTIME_RPC_URL=configuration["rpc_url"],
        TEE_INFERENCE_IMAGE_DIGEST=configuration["image_digest"],
    )
    connection, certificate, _peer = _connection(origin, timeout=90)
    try:
        fresh = secrets.token_bytes(32)
        connection.request(
            "POST", "/v1/attestation", body=fresh, headers={"Content-Type": "application/octet-stream"}
        )
        response = connection.getresponse()
        raw = response.read(262145)
        if response.status != 200:
            raise ValueError("Fresh receiver attestation unavailable")
        verify_session_evidence(raw, fresh, certificate, origin, key, deployment_validator=verify_deployment)
        if connection.sock is None:
            raise ValueError("Attested TLS connection closed before control authorization")
        # Credentials are sent only on this same, now authenticated TLS connection.
        body = json.dumps({"operation": operation, "challenge": challenge}, separators=(",", ":")).encode()
        connection.request(
            "POST",
            "/v1/evaluation/receiver",
            body=body,
            headers={
                "Authorization": "Bearer " + os.environ["W0_PRIVATE_KEY"],
                "Content-Type": "application/json",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        raw = response.read(1024 * 1024 + 1)
        if response.status != 200 or len(raw) > 1024 * 1024:
            raise ValueError("Bounded receiver control unavailable")
        evidence = json.loads(raw)
    finally:
        connection.close()
    claims = json.loads(evidence["claims_json"])
    if claims != evidence["claims"] or claims["challenge"] != challenge or claims["operation"] != operation:
        raise ValueError("Receiver state is not bound to the requested operation")
    quote = bytes.fromhex(evidence["quote"].removeprefix("0x"))
    report = hashlib.sha512(
        b"VITA-FL:native-receiver-evaluation:v1\0" + evidence["claims_json"].encode()
    ).digest()
    appraisal = verify_quote_with_phala(quote, report)
    if appraisal.get("verified") is not True:
        raise ValueError("Receiver-state quote rejected")
    events, _ = _verify_rtmr3(evidence["event_log"], quote)
    _verify_app_compose(
        evidence["app_compose"],
        events,
        configuration["image_digest"],
        configuration["gm_storage"],
        configuration["registry"],
        configuration["chain_id"],
        configuration["rpc_url"],
    )
    return evidence


def restart(configuration, directory):
    before = command(configuration, "state")
    old = before["claims"]["pid"]
    requested = command(configuration, "restart")
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        try:
            after = command(configuration, "state")
            if after["claims"]["pid"] and after["claims"]["pid"] != old:
                record = {
                    "before": before,
                    "requested": requested,
                    "after": after,
                    "scope": "native receiver process replaced inside the same workload; TLS and participant keys retained",
                }
                directory = Path(directory)
                directory.mkdir(parents=True, exist_ok=True)
                (directory / "native-receiver-restart.json").write_text(json.dumps(record, indent=2) + "\n")
                return record
        except Exception:
            pass
        time.sleep(1)
    raise TimeoutError("Native receiver replacement not independently confirmed")
