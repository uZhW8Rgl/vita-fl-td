"""Reproducible cloud component, admission replay and storage experiments.

SMEW supervises SMA, which invokes this driver with a pinned public YAML
configuration. Credentials are environment-only; evidence includes real quotes.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace

import httpx
import yaml
from eth_abi import decode, encode
from eth_utils import keccak

from .clients import Budget, Chain
from .config import _json_context, _positive, _url
from .hardware_probe import CUSTODY_BOOLEANS, KEY_FINGERPRINTS, appraise
from .results import CheckFailed, Results

COMPONENT_CASES = {
    "valid_pop",
    "same_proof_twice",
    "concurrent_same_proof",
    "changed_body",
    "changed_method",
    "changed_url",
    "changed_token",
    "changed_session",
    "expired_pop",
    "valid_token",
    "expired_token",
    "valid_real_quote_session",
    "restart_old_session",
    "expired_session",
    "production_model_receive",
}
ADMISSION_TYPES = [
    "bytes",
    "(uint32,string,bytes)[]",
    "bytes",
    "address",
    "address",
    "string",
    "string",
    "bytes",
    "bytes32",
    "bytes",
]


@dataclass
class CloudExperimentConfig:
    scenario: str
    target: dict
    context: dict = field(default_factory=dict)
    timeout_seconds: float = 600

    def validate(self):
        if self.scenario not in {"cloud-components", "admission-replay", "storage-audit"}:
            raise ValueError("unknown cloud experiment")
        _json_context(self.target, "target")
        _json_context(self.context, "context")
        _positive(self.timeout_seconds, "timeout_seconds")
        if self.scenario == "cloud-components":
            _url(self.target["probe_url"], "probe_url", https=True)
            for key in ("policy_file", "vita_repo", "token_env", "expected_app_id", "image_digest"):
                if not isinstance(self.target.get(key), str) or not self.target[key]:
                    raise ValueError("public probe identity/policy and token environment name required")
        elif self.scenario == "admission-replay":
            _url(self.target["rpc_url"], "rpc_url")
            if self.target.get("expected_worker_count") != 6:
                raise ValueError("all six admission cases must be selected")
        else:
            if set(self.target.get("evidence", {})) != {"baseline", "unapproved_image"}:
                raise ValueError("storage audit requires both original and substituted evidence")


def load(path):
    value = yaml.safe_load(Path(path).read_text())
    if not isinstance(value, dict) or value.pop("schema_version", None) != 1:
        raise ValueError("cloud experiment schema_version: 1 required")
    config = CloudExperimentConfig(**value)
    config.validate()
    return config


def components(result, config):
    target = config.target
    challenge = secrets.token_hex(32)
    policy = json.loads(Path(target["policy_file"]).read_text())
    policy.update(variant_image_digest=target["image_digest"], expected_app_id=target["expected_app_id"])
    with httpx.Client(timeout=min(180, config.timeout_seconds), trust_env=False) as client:
        with client.stream(
            "POST",
            target["probe_url"],
            content=challenge.encode(),
            headers={"Authorization": "Bearer " + os.environ[target["token_env"]]},
        ) as reply:
            reply.raise_for_status()
            raw = bytearray()
            for chunk in reply.iter_bytes():
                raw.extend(chunk)
                if len(raw) > 1024 * 1024:
                    raise ValueError("bounded public evidence required")
    evidence = json.loads(raw)
    if set(evidence) != {"claims", "claims_json", "quote", "event_log", "app_compose", "security_report"}:
        raise ValueError("unexpected remote report fields")
    report = evidence["security_report"]
    if not isinstance(report, dict) or set(report) != {
        "schema_version",
        "challenge",
        "checks",
        "status",
        "storage_observations",
        "session_evidence_base64",
        "boundary",
    }:
        raise ValueError("closed public component report required")
    if not isinstance(report["checks"], list):
        raise ValueError("named component observations required")
    for check in report["checks"]:
        if not isinstance(check, dict) or set(check) != {"name", "passed", "actual", "expected"}:
            raise ValueError("closed component observation required")
        expected_type = int if check["name"] == "concurrent_same_proof" else bool
        if type(check["actual"]) is not expected_type or type(check["expected"]) is not expected_type:
            raise ValueError("boolean decisions and integer acceptance counts must remain distinct")
    claims, appraisal = appraise(evidence, challenge, policy, vita_repo=target["vita_repo"])
    result.write("component-evidence.json", evidence)
    result.check("genuine_quote", appraisal["verified"] is True)
    result.check("fresh_report_challenge", report["challenge"], challenge)
    checks = report["checks"]
    result.check(
        "exact_component_case_set", sorted(check["name"] for check in checks), sorted(COMPONENT_CASES)
    )
    for check in checks:
        # Recompute the verdict from the observed value and predeclared oracle;
        # a producer's PASS label is insufficient.
        expected = 1 if check["name"] == "concurrent_same_proof" else True
        result.check("component:" + check["name"], check["actual"], expected)
        result.check("oracle:" + check["name"], check["expected"], expected)
    for key in CUSTODY_BOOLEANS:
        if key != "retained_ciphertext_decryptable":
            result.check(key, claims[key])
    result.data["storage_observations"] = report["storage_observations"]
    result.data["limitations"] = [
        report["boundary"],
        "Expiry checks use explicit controlled clock values; sessions use the actual dstack quote issuer.",
        "PoP component calls are not captured/replayed HTTP traffic from the production receiver.",
    ]


def admission(result, config):
    target = config.target
    chain = Chain(
        SimpleNamespace(rpc_url=target["rpc_url"], gm_storage_address=target["gm_storage"]),
        Budget(config.timeout_seconds),
    )
    try:
        identity = chain.connect()
        registry = identity["device_registry"]
        result.check("expected_registry", registry, target["expected_registry"].lower())
        result.check("expected_chain", identity["chain_id"], target["expected_chain_id"])
        block = chain.rpc("eth_blockNumber", [])
        result.check("frozen_roster", chain.call(registry, "runRosterFrozen()", ["bool"], block=block)[0])
        topic = "0x" + keccak(text="DeviceRegistered(address,uint256,bytes32)").hex()
        events = chain.rpc(
            "eth_getLogs", [{"address": registry, "fromBlock": "0x0", "toBlock": block, "topics": [topic]}]
        )
        result.check("six_real_admissions", len(events), 6)
        selector = keccak(text="registerDeviceWithAttestedAppCompose(" + ",".join(ADMISSION_TYPES) + ")")[:4]
        records = []
        for index, event in enumerate(events):
            tx = chain.rpc("eth_getTransactionByHash", [event["transactionHash"]])
            receipt = chain.rpc("eth_getTransactionReceipt", [event["transactionHash"]])
            data = bytes.fromhex(tx["input"][2:])
            result.check(f"{index}:original_admission_mined", receipt["status"], "0x1")
            result.check(f"{index}:selector", data[:4].hex(), selector.hex())
            args = list(decode(ADMISSION_TYPES, data[4:]))
            participant = args[3].lower()
            nonce = chain.call(
                registry, "registrationNonces(address)", ["uint256"], [participant], ["address"], block
            )[0]
            result.check(f"{index}:nonce_advanced", nonce, int(event["topics"][2], 16) + 1)
            modified = list(args)
            modified[4], modified[7] = "0x" + "ab" * 20, b"replacement-public-key"
            cases = [
                ("exact_replay", tx["from"], data, "device already registered"),
                ("wrong_sender", participant, data, "sender/action key mismatch"),
                (
                    "replacement_keys",
                    modified[4],
                    selector + encode(ADMISSION_TYPES, modified),
                    "device already registered",
                ),
            ]
            for name, sender, payload, expected in cases:
                chain.sequence += 1
                reply = chain.http.post(
                    "",
                    json={
                        "jsonrpc": "2.0",
                        "id": chain.sequence,
                        "method": "eth_call",
                        "params": [{"to": registry, "from": sender, "data": "0x" + payload.hex()}, block],
                    },
                    timeout=30,
                )
                reply.raise_for_status()
                body = reply.json()
                result.check(f"{index}:{name}:rpc_id", body.get("id"), chain.sequence)
                encoded = (body.get("error") or {}).get("data", "")
                result.check(
                    f"{index}:{name}:reverted", isinstance(encoded, str) and encoded.startswith("0x08c379a0")
                )
                reason = decode(["string"], bytes.fromhex(encoded[10:]))[0]
                result.check(f"{index}:{name}:guard", reason, expected)
            result.check(
                f"{index}:nonce_unchanged",
                chain.call(registry, "registrationNonces(address)", ["uint256"], [participant], ["address"])[
                    0
                ],
                nonce,
            )
            records.append({"transaction": tx, "receipt_status": receipt["status"], "recorded_event": event})
        result.write("admission-evidence.json", {"identity": identity, "block": block, "admissions": records})
        result.data["limitations"] = [
            "Read-only eth_call; no signed/mined replay attack transaction.",
            "Registered-device and sender guards reject before repeat DCAP appraisal; nonce-only/fresh-enrollment attacks are not measured.",
        ]
    finally:
        chain.close()


def storage(result, config):
    target = config.target
    policies = json.loads(Path(target["policy_file"]).read_text())
    facts = {}
    for name, filename in target["evidence"].items():
        evidence = json.loads(Path(filename).read_text())
        policy = {
            **policies,
            "variant_image_digest": target["images"][name],
            "expected_app_id": target["expected_app_id"],
        }
        claims, appraisal = appraise(
            evidence, evidence["claims"]["challenge"], policy, vita_repo=target["vita_repo"]
        )
        result.check(name + ":quote_verified", appraisal["verified"] is True)
        for custody_field in CUSTODY_BOOLEANS:
            if custody_field != "retained_ciphertext_decryptable":
                result.check(name + ":" + custody_field, claims[custody_field])
        result.write(name + "-storage-evidence.json", evidence)
        facts[name] = claims
    baseline, substituted = facts["baseline"], facts["unapproved_image"]
    for key in KEY_FINGERPRINTS:
        result.check(key + ":changed", baseline[key] != substituted[key])
    result.check(
        "original_ciphertext_retained",
        baseline["retained_ciphertext_sha256"],
        substituted["retained_ciphertext_sha256"],
    )
    result.check("previous_ciphertext_inaccessible", substituted["retained_ciphertext_decryptable"], False)
    digest = baseline["retained_plaintext_model_sha256"]
    result.check("production_receive_fixture_exists", isinstance(digest, str) and len(digest) == 64)
    observed = digest == substituted["retained_plaintext_model_sha256"]
    result.data["storage_observations"] = {
        "plaintext_readable_by_substituted_image": observed,
        "baseline_plaintext_sha256": digest,
        "substituted_plaintext_sha256": substituted["retained_plaintext_model_sha256"],
    }
    result.data["limitations"] = [
        "Actual production receive/write code with a random test model in a dedicated persistent test volume.",
        "Production workers use writable container storage; this experiment is not a forensic examination of their original disks.",
    ]
    result.check("no_plaintext_recoverable_by_substituted_image", observed, False)


def run(config, directory):
    result = Results(Path(directory), config)
    result.data["driver_source_sha256"] = {
        source.name: __import__("hashlib").sha256(source.read_bytes()).hexdigest()
        for source in sorted(Path(__file__).parent.glob("*.py"))
    }
    try:
        {"cloud-components": components, "admission-replay": admission, "storage-audit": storage}[
            config.scenario
        ](result, config)
        result.data["status"] = "PASS"
    except CheckFailed as error:
        result.data["status"] = "FAIL"
        result.data["errors"].append(str(error))
    except Exception as error:
        result.data["status"] = "ERROR"
        result.data["errors"].append(type(error).__name__)
    finally:
        result.save()
        with zipfile.ZipFile(
            result.directory / "evaluation-evidence.zip", "w", zipfile.ZIP_DEFLATED
        ) as archive:
            for source in result.directory.glob("*-evidence.json"):
                archive.write(source, source.name)
    return result.data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--publish-artifacts", type=Path)
    parser.add_argument("--plan", action="store_true")
    args = parser.parse_args(argv)
    config = load(args.config)
    if args.plan:
        print(json.dumps({"scenario": config.scenario, "valid": True}))
        return 0
    directory = args.output or Path("results") / uuid.uuid4().hex
    result = run(config, directory)
    if args.publish_artifacts:
        from .cli import publish

        publish(directory, args.publish_artifacts)
    print(json.dumps({"status": result["status"], "run_id": result["run_id"], "directory": str(directory)}))
    return {"PASS": 0, "FAIL": 1, "ERROR": 2}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
