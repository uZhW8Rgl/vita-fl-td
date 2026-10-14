"""Genuine-quote appraisal for the dedicated key-probe workload.

The probe URL/variant image and platform measurements come from local policy.
Provider restart/image operations are explicit bounded argv adapters; they must
restore a dedicated test deployment, never silently alter a normal worker.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import secrets
import sys
from pathlib import Path

import httpx

from .config import _url
from .process import run_json_command
from .transparency_air_audit import _modules, _quote_configuration, checked, need

KEY_FINGERPRINTS = (
    "rsa_public_key_sha256",
    "action_public_key_sha256",
    "sello_public_key_sha256",
    "air_public_key_sha256",
)
CUSTODY_BOOLEANS = (
    "python_keys_match",
    "key_possession_verified",
    "private_files_on_tmpfs",
    "private_file_modes",
    "no_swap",
    "core_dump_disabled",
    "retained_ciphertext_decryptable",
)
ADDITIONAL_KEY_FIELDS = (
    set(KEY_FINGERPRINTS[1:])
    | set(CUSTODY_BOOLEANS)
    | {"retained_ciphertext_sha256", "retained_plaintext_model_sha256"}
)


def appraise(evidence, challenge, policy, *, vita_repo):
    _, client, attestation, _, _ = _modules(vita_repo)
    timeout = policy.get("quote_timeout_seconds", 20)
    need(
        type(timeout) in (int, float) and math.isfinite(timeout) and 0 < timeout <= 30,
        "key-probe",
        "INVALID_QUOTE_TIMEOUT",
    )
    policy = {**policy, "quote_timeout_seconds": timeout}
    claims_json = evidence.get("claims_json")
    need(isinstance(claims_json, str) and len(claims_json) <= 4096, "key-probe", "CLAIMS_REQUIRED")
    claims = json.loads(claims_json)
    expected = {
        "schema_version",
        "challenge",
        "app_id",
        "app_compose_sha256",
        "state_present_before",
        "state_sha256",
        "kms_material_obtained",
        "key_outcome",
        "rsa_public_key_sha256",
    }
    if isinstance(claims, dict) and claims.get("schema_version") in {2, 4, 5}:
        expected |= {"process_instance_id", "system_boot_id"}
    if isinstance(claims, dict) and claims.get("schema_version") in {3, 4, 5}:
        expected.add("key_lifecycle")
    if isinstance(claims, dict) and claims.get("schema_version") == 5:
        expected |= ADDITIONAL_KEY_FIELDS
        if "security_report" in evidence:
            expected.add("security_report_sha256")
            report = json.dumps(
                evidence["security_report"], separators=(",", ":"), ensure_ascii=True
            ).encode()
            need(
                hashlib.sha256(report).hexdigest() == claims.get("security_report_sha256"),
                "key-probe",
                "SECURITY_REPORT_HASH_MISMATCH",
            )
        need(
            all(type(claims.get(key)) is bool for key in CUSTODY_BOOLEANS),
            "key-probe",
            "CUSTODY_BOOLEAN_REQUIRED",
        )
        need(
            all(re.fullmatch("[0-9a-f]{64}", str(claims.get(key, ""))) for key in KEY_FINGERPRINTS),
            "key-probe",
            "ALL_PUBLIC_KEYS_REQUIRED",
        )
        need(
            re.fullmatch("[0-9a-f]{64}", str(claims.get("retained_ciphertext_sha256", ""))) is not None,
            "key-probe",
            "CIPHERTEXT_HASH_REQUIRED",
        )
        need(
            claims.get("retained_plaintext_model_sha256") is None
            or re.fullmatch("[0-9a-f]{64}", str(claims.get("retained_plaintext_model_sha256"))) is not None,
            "key-probe",
            "PLAINTEXT_HASH_INVALID",
        )
    need(
        isinstance(claims, dict) and set(claims) == expected and claims == evidence.get("claims"),
        "key-probe",
        "CLAIMS_SCHEMA_MISMATCH",
    )
    need(
        type(claims["schema_version"]) is int
        and claims["schema_version"] in {1, 2, 3, 4, 5}
        and claims["challenge"] == challenge,
        "key-probe",
        "CHALLENGE_MISMATCH",
    )
    need(
        isinstance(claims["app_id"], str)
        and 0 < len(claims["app_id"]) <= 256
        and type(claims["state_present_before"]) is bool
        and type(claims["kms_material_obtained"]) is bool
        and claims["key_outcome"]
        in {
            "KEY_CREATED",
            "KEY_RECOVERED",
            "KEY_HELD_IN_MEMORY",
            "UNSEAL_REJECTED",
            "KMS_DERIVATION_FAILED",
        },
        "key-probe",
        "CLAIMS_VALUE_MISMATCH",
    )
    if claims["schema_version"] in {3, 4, 5}:
        need(
            claims["key_lifecycle"] == "ephemeral-workload-v1"
            and claims["state_present_before"] is False
            and claims["state_sha256"] is None
            and claims["kms_material_obtained"] is False
            and claims["key_outcome"] == "KEY_HELD_IN_MEMORY",
            "key-probe",
            "EPHEMERAL_KEY_PROFILE_MISMATCH",
        )
    need(
        json.dumps(claims, separators=(",", ":"), ensure_ascii=True) == claims_json,
        "key-probe",
        "NON_CANONICAL_CLAIMS",
    )
    if policy.get("expected_app_id"):
        observed_app = claims["app_id"].removeprefix("0x").removeprefix("app_")
        need(observed_app == policy["expected_app_id"], "key-probe", "APPLICATION_ID_MISMATCH")
    compose = evidence["app_compose"]
    need(
        hashlib.sha256(compose.encode()).hexdigest() == claims["app_compose_sha256"],
        "key-probe",
        "MANIFEST_MISMATCH",
    )
    with checked("key-probe"):
        quote = bytes.fromhex(evidence["quote"].removeprefix("0x"))
        measurements = attestation.parse_tdx_quote(quote)
        report = hashlib.sha512(b"VITA-FL:key-evaluation:v1\0" + claims_json.encode()).digest()
        need(measurements["reportdata"] == report, "key-probe", "REPORTDATA_MISMATCH")
        with _quote_configuration(policy, attestation):
            appraisal = attestation.verify_quote_with_phala(quote, report)
        events, _ = client._verify_rtmr3(evidence["event_log"], quote)
        app_hash = [e for e in events if e.get("event") == "compose-hash"]
        need(
            len(app_hash) == 1 and app_hash[0]["event_payload"] == claims["app_compose_sha256"],
            "key-probe",
            "RTMR3_MANIFEST_MISMATCH",
        )
        # Identify the declared experimental variant, independently of whether
        # that variant is approved by the training registry.
        import yaml

        manifest = json.loads(compose)
        services = yaml.safe_load(manifest["docker_compose_file"])["services"]
        need(isinstance(services, dict) and len(services) == 1, "key-probe", "ONE_WORKLOAD_REQUIRED")
        image = next(iter(services.values()))["image"]
        need(
            client._normalize_digest(image) == client._normalize_digest(policy["variant_image_digest"]),
            "key-probe",
            "VARIANT_IMAGE_MISMATCH",
        )
    return claims, appraisal


def registry_decision(configuration, evidence):
    """Read the registry's actual image/role allowlist on a pinned block.

    This tests workload policy with an authenticated real manifest. It does not
    claim fresh enrolment, REPORTDATA enrolment checks or a sent transaction.
    """
    from types import SimpleNamespace

    from .clients import Budget, Chain

    config = SimpleNamespace(rpc_url=configuration["rpc_url"], gm_storage_address=configuration["gm_storage"])
    _url(config.rpc_url, "rpc_url")
    chain = Chain(config, Budget(60))
    try:
        if configuration.get("policy_registry_only"):
            registry = configuration["registry"]
            if (
                int(chain.rpc("eth_chainId", []), 16) != configuration["expected_chain_id"]
                or chain.rpc("eth_getCode", [registry, "latest"]) == "0x"
            ):
                raise ValueError("isolated policy registry domain/code differs")
        else:
            identity = chain.connect()
            registry = identity["device_registry"]
        if registry.lower() != configuration["registry"].lower():
            raise ValueError("registry is not in the locally selected ledger domain")
        block = chain.rpc("eth_blockNumber", [])
        manifest = evidence["app_compose"].encode()
        from eth_abi import decode, encode
        from eth_utils import keccak

        data = "0x" + (keccak(text="workloadIdentity(bytes)")[:4] + encode(["bytes"], [manifest])).hex()
        chain.sequence += 1
        reply = chain.http.post(
            "",
            json={
                "jsonrpc": "2.0",
                "id": chain.sequence,
                "method": "eth_call",
                "params": [{"to": registry, "data": data}, block],
            },
            timeout=30,
        )
        reply.raise_for_status()
        body = reply.json()
        if body.get("id") != chain.sequence:
            raise RuntimeError("policy RPC correlation failed")
        if "error" in body:
            encoded = body["error"].get("data", "")
            if isinstance(encoded, str) and encoded.startswith("0x08c379a0"):
                reason = decode(["string"], bytes.fromhex(encoded[10:]))[0]
                if reason in {
                    "worker execution override not allowed",
                    "worker command override not allowed",
                    "command override not allowed",
                    "entrypoint override not allowed",
                }:
                    return False
            raise RuntimeError("unclassified policy RPC failure")
        actual_image = decode(["bytes32", "bytes32"], bytes.fromhex(body["result"].removeprefix("0x")))[1]
        expected_image = chain.call(registry, "expectedWorkerImageDigest()", ["bytes32"], block=block)[0]
        role = chain.call(registry, "workerPolicyHash(bytes)", ["bytes32"], [manifest], ["bytes"], block)[0]
        allowed_role = chain.call(
            registry, "allowedWorkerPolicyHashes(bytes32)", ["bool"], [role], ["bytes32"], block
        )[0]
        return bool(actual_image == expected_image and allowed_role)
    finally:
        chain.close()


def execute(payload):
    name, configuration = payload["case"], payload["configuration"]
    policy = json.loads(Path(configuration["policy_file"]).read_text())
    policy["variant_image_digest"] = configuration["variant_image_digest"]
    if configuration.get("expected_app_id"):
        policy["expected_app_id"] = configuration["expected_app_id"]
    vita_repo = configuration["vita_repo"]
    _url(configuration["probe_url"], "probe_url", https=True)
    prepared = False
    if configuration.get("prepare_command") and not configuration.get("restore_command"):
        raise ValueError("preparation requires a restoration command")
    try:
        if configuration.get("prepare_command"):
            reply = run_json_command(
                configuration["prepare_command"],
                payload,
                Path(configuration["work_directory"]) / "prepare.private.json",
                configuration.get("lifecycle_timeout_seconds", 600),
            )
            if reply != {"schema_version": 1, "ready": True, "case": name, "challenge": payload["challenge"]}:
                raise ValueError("variant preparation unconfirmed")
            prepared = True
        for attempt in range(3):
            try:
                with httpx.Client(trust_env=False, follow_redirects=False) as client:
                    with client.stream(
                        "POST",
                        configuration["probe_url"],
                        content=payload["challenge"].encode(),
                        headers={
                            "Authorization": "Bearer " + os.environ[configuration["probe_token_env"]],
                            "Connection": "close",
                        }
                        if configuration.get("probe_token_env")
                        else {"Connection": "close"},
                        timeout=120,
                    ) as response:
                        response.raise_for_status()
                        parts, size = [], 0
                        for part in response.iter_bytes():
                            size += len(part)
                            if size > 1024 * 1024:
                                raise ValueError("probe response too large")
                            parts.append(part)
                        raw = b"".join(parts)
                break
            except httpx.TransportError:
                if attempt == 2:
                    raise
                # A network failure is neither evidence nor an access denial.
                # State-loss trials must re-establish their exact precondition:
                # the lost response may already have initialized a replacement.
                if name == "missing_sealed_state":
                    for action in ("restore", "prepare"):
                        confirmation = run_json_command(
                            configuration[action + "_command"],
                            payload,
                            Path(configuration["work_directory"]) / (action + ".private.json"),
                            configuration.get("lifecycle_timeout_seconds", 600),
                        )
                        flag = "restored" if action == "restore" else "ready"
                        if confirmation != {
                            "schema_version": 1,
                            flag: True,
                            "case": name,
                            "challenge": payload["challenge"],
                        }:
                            raise RuntimeError("Transport retry state precondition unconfirmed")
                retry_file = Path(payload.get("evidence_directory", configuration["work_directory"]))
                retry_file.mkdir(parents=True, exist_ok=True)
                (retry_file / "transport-retries.json").write_text(
                    json.dumps({"transport_errors": attempt + 1})
                )
        evidence = json.loads(raw)
        claims, appraisal = appraise(evidence, payload["challenge"], policy, vita_repo=vita_repo)
        within_lifetime_stable = None
        if claims["schema_version"] == 5:
            repeated_challenge = secrets.token_hex(32)
            with httpx.Client(trust_env=False, follow_redirects=False) as client:
                repeated = client.post(
                    configuration["probe_url"],
                    content=repeated_challenge.encode(),
                    headers={"Authorization": "Bearer " + os.environ[configuration["probe_token_env"]]},
                    timeout=120,
                )
                repeated.raise_for_status()
                second = repeated.json()
            repeated_claims, _ = appraise(second, repeated_challenge, policy, vita_repo=vita_repo)
            within_lifetime_stable = all(
                claims[k] == repeated_claims[k]
                for k in (*KEY_FINGERPRINTS, "process_instance_id", "system_boot_id")
            )
            directory = Path(payload.get("evidence_directory", configuration["work_directory"]))
            directory.mkdir(parents=True, exist_ok=True)
            (directory / (name + "-repeat-key-evidence.json")).write_text(json.dumps(second, indent=2) + "\n")
        need(
            set(evidence) == {"claims_json", "claims", "quote", "event_log", "app_compose"},
            "key-probe",
            "UNEXPECTED_PUBLIC_EVIDENCE_FIELDS",
        )
        evidence_dir = Path(payload.get("evidence_directory", configuration["work_directory"]))
        evidence_dir.mkdir(parents=True, exist_ok=True)
        (evidence_dir / (name + "-key-evidence.json")).write_bytes(raw)
        admitted = registry_decision(configuration, evidence)
        if payload["scenario"] == "workload-substitution":
            code = "POLICY_ACCEPTED" if admitted else "POLICY_REJECTED"
        elif claims["key_outcome"] == "KMS_DERIVATION_FAILED":
            raise RuntimeError("unclassified KMS derivation failure is not an authenticated access denial")
        elif claims["key_outcome"] == "UNSEAL_REJECTED":
            code = "KEY_UNAVAILABLE"
        elif payload.get("baseline"):
            code = (
                "SAME_KEY"
                if claims["rsa_public_key_sha256"] == payload["baseline"]["rsa_public_key_sha256"]
                else "DIFFERENT_KEY"
            )
        else:
            code = "KEY_AVAILABLE"
        # Relationship decisions are subsequently checked against the baseline
        # fingerprint by the suite; labels alone never establish continuity.
        facts = {
            **({"key_lifecycle": claims["key_lifecycle"]} if claims["schema_version"] in {3, 4, 5} else {}),
            **({key: claims[key] for key in ADDITIONAL_KEY_FIELDS} if claims["schema_version"] == 5 else {}),
            **(
                {"within_lifetime_stable": within_lifetime_stable}
                if within_lifetime_stable is not None
                else {}
            ),
            "rsa_public_key_sha256": claims["rsa_public_key_sha256"],
            "app_id": claims["app_id"],
            "key_outcome": claims["key_outcome"],
            "state_sha256": claims["state_sha256"],
            "state_present_before": claims["state_present_before"],
            "kms_material_obtained": claims["kms_material_obtained"],
            "quote_authenticated": appraisal["verified"] is True,
            "image_identified": True,
            "registry_policy_accepted": admitted,
            **(
                {key: claims[key] for key in ("process_instance_id", "system_boot_id")}
                if claims["schema_version"] in {2, 4, 5}
                else {}
            ),
        }
        return {
            "schema_version": 1,
            "execution_mode": "deployed-probe",
            "case": name,
            "challenge": payload["challenge"],
            "code": code,
            "facts": facts,
            "evidence_sha256": hashlib.sha256(raw).hexdigest(),
        }
    finally:
        if configuration.get("restore_command"):
            restored = run_json_command(
                configuration["restore_command"],
                payload,
                Path(configuration["work_directory"]) / "restore.private.json",
                configuration.get("lifecycle_timeout_seconds", 600),
            )
            if restored != {
                "schema_version": 1,
                "restored": True,
                "case": name,
                "challenge": payload["challenge"],
            }:
                raise RuntimeError("variant restoration unconfirmed")
        elif prepared:
            raise RuntimeError("prepared variant has no restoration command")


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    response = execute(json.load(sys.stdin))
    print(json.dumps(response))


if __name__ == "__main__":
    main()
