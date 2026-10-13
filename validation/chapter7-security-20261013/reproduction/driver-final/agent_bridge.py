"""Execute the existing VITA-FL verifier in its configured agent environment.

Run this module with the agent's Python dependencies and identity configuration.
The transport and all cryptographic checks remain the application's real code.
The captured RA-TLS session is kept only in memory for same-session mutations.
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import json
import struct
import sys
import time
from pathlib import Path


def mutations(client, captured, expected_image):
    from tee_inference.air.v1 import AirVerificationError

    bundle_bytes, _, session = captured
    bundle = client._decode_bundle(bundle_bytes)
    request = bundle[2]
    control_started = time.perf_counter()
    control = client.verify_tee_inference_bundle(
        bundle_bytes, request, expected_image, verified_session=session
    )
    outcomes = [
        {
            "name": "unmodified",
            "expected": "accept",
            "actual": "accept",
            "passed": True,
            "elapsed_seconds": time.perf_counter() - control_started,
        }
    ]

    changed_response = copy.deepcopy(bundle)
    response = client.decode_response(bundle[3])
    probabilities = list(struct.unpack("<14d", response[6]))
    probabilities[0] = 0.25 if probabilities[0] != 0.25 else 0.75
    response[6] = struct.pack("<14d", *probabilities)
    response[7] = bytes(int(value >= 0.5) for value in probabilities)
    changed_response[3] = client.encode_deterministic(response)

    other_request = client.decode_request(request)
    other_request[2] = bytes([other_request[2][0] ^ 1]) + other_request[2][1:]

    changed_log = copy.deepcopy(bundle)
    # Append a valid but different RTMR3 event, so the expected failure is
    # replay mismatch rather than an arbitrary JSON/parser error.
    event_log = json.loads(bundle[7])
    events = event_log if isinstance(event_log, list) else event_log.get("events")
    if not isinstance(events, list):
        raise RuntimeError("unsupported live event-log format")
    candidates = [event for event in events if event.get("imr") == 3]
    if not candidates:
        raise RuntimeError("valid control evidence contains no RTMR3 event")
    events.append(copy.deepcopy(candidates[-1]))
    changed_log[7] = json.dumps(event_log)
    wrong_image = "sha256:" + ("0" * 64 if expected_image != "sha256:" + "0" * 64 else "1" * 64)
    cases = [
        (
            "changed_response",
            client.encode_deterministic(changed_response),
            request,
            expected_image,
            "RESPONSE_HASH_MISMATCH",
        ),
        (
            "changed_request",
            bundle_bytes,
            client.encode_deterministic(other_request),
            expected_image,
            "bundle request does not match the submitted request",
        ),
        (
            "wrong_image",
            bundle_bytes,
            request,
            wrong_image,
            "attested inference image digest violates local policy",
        ),
        (
            "changed_event_log",
            client.encode_deterministic(changed_log),
            request,
            expected_image,
            "replayed RTMR3 does not match the signed quote",
        ),
    ]
    for name, raw, exact, digest, expected in cases:
        started = time.perf_counter()
        try:
            client.verify_tee_inference_bundle(raw, exact, digest, verified_session=session)
        except (client.TeeInferenceVerificationError, AirVerificationError) as exc:
            actual = getattr(exc, "code", None) or str(exc)
            outcomes.append(
                {
                    "name": name,
                    "expected": expected,
                    "actual": actual,
                    "passed": actual == expected,
                    "elapsed_seconds": time.perf_counter() - started,
                }
            )
        else:
            outcomes.append(
                {
                    "name": name,
                    "expected": expected,
                    "actual": "accept",
                    "passed": False,
                    "elapsed_seconds": time.perf_counter() - started,
                }
            )
        # Unrelated exceptions deliberately propagate as ERROR, never a PASS.
    return control, outcomes


def execute(payload, vita_repo):
    sys.path.insert(0, str(vita_repo.resolve()))
    from agent import tee_inference_client as client

    expected_system = payload["expected_system"]
    actual_gm, actual_registry, actual_chain, _ = client._required_contract_policy()
    if (
        actual_gm != expected_system["gm_storage"].lower()
        or actual_registry != expected_system["device_registry"].lower()
        or actual_chain != expected_system["chain_id"]
    ):
        raise RuntimeError("agent identity configuration is bound to another system under test")
    captured = []
    original = client._post_job_inference

    def capture(*args, **kwargs):
        result = original(*args, **kwargs)
        captured.append(result)
        return result

    client._post_job_inference = capture
    started = time.perf_counter()
    try:
        result = client.run_verified_tee_inference(
            index=payload.get("index", 0),
            endpoint=payload.get("endpoint"),
            expected_image_digest=payload.get("expected_image_digest"),
            evidence_path=str(Path(payload["output_directory"]) / "evidence.cbor"),
            timeout_seconds=max(1, int(payload.get("timeout_seconds", 120))),
        )
    finally:
        client._post_job_inference = original
    inference_seconds = time.perf_counter() - started
    if len(captured) != 1:
        raise RuntimeError("expected exactly one live inference response")
    manifest = client.decode_manifest(client._decode_bundle(captured[0][0])[9])
    provenance = manifest[5]
    expected_model = payload["expected_model"]
    if provenance[3] != expected_model["model_round"] or provenance[4] != expected_model["model"]:
        raise RuntimeError("inference used another finalized model than the scenario observed")
    expected = payload.get("expected_image_digest") or client.DEFAULT_TEE_IMAGE_DIGEST
    checks = []
    if payload.get("manipulation"):
        if len(captured) != 1:
            raise RuntimeError("expected exactly one live inference response")
        _, checks = mutations(client, captured[0], expected)
    return {
        "schema_version": 1,
        "ok": result.get("ok") is True,
        "stage": result.get("stage"),
        "verification": result.get("verification"),
        "transparency_log": result.get("transparency_log"),
        "job_id": result.get("job_id"),
        "evidence_path": result.get("evidence_path"),
        "mutation_checks": checks,
        "model_provenance": {
            "chain_id": provenance[1],
            "gm_storage": "0x" + provenance[2].hex(),
            "round": provenance[3],
            "model_cid": provenance[4],
            "model_hash": "0x" + provenance[5].hex(),
        },
        "total_seconds": inference_seconds,
        "evaluation_seconds": time.perf_counter() - started,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--vita-repo", required=True, type=Path)
    args = parser.parse_args()
    payload = json.load(sys.stdin)
    # Application diagnostics must not corrupt the JSON protocol.
    with contextlib.redirect_stdout(sys.stderr):
        response = execute(payload, args.vita_repo)
    print(json.dumps(response))


if __name__ == "__main__":
    main()
