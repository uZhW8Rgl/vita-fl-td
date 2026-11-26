"""Measure inference with the same bootstrap publication across a Phala restart."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import ssl
import sys
import tempfile
import time
import traceback
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import cbor2
import httpx
import yaml
from deploy_worker import load_profile

from vita_fl_td.broker_key_experiment import admitted_fingerprints
from vita_fl_td.clients import Budget, Chain, readable
from vita_fl_td.phala_lifecycle import PhalaLifecycle
from vita_fl_td.results import CheckFailed, Results


@dataclass
class Condition:
    scenario: str
    context: dict


def release_count(deployment):
    config = httpx.get(deployment["kms_origin"] + "/v2/config", timeout=15).raise_for_status().json()
    if (
        config["policy"] != deployment["kms"]["policy"]
        or config["serviceId"] != deployment["kms"]["serviceId"]
    ):
        raise ValueError("KMS context changed")
    return config["completedAdmissions"]


def receiver(chain, deployment):
    authorized, origin, key = chain.call(
        deployment["kms"]["registry"],
        "getSelloReceiver(address)",
        ["bool", "string", "bytes32"],
        [deployment["participant"]],
        ["address"],
    )
    return {"authorized": authorized, "origin": origin, "sello_key": readable(key)}


def wait_for(predicate, seconds, meaning):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(3)
    raise TimeoutError(meaning)


def worker_is_healthy(api, worker):
    composition = api.request("GET", f"/cvms/{worker}/composition")
    return any(
        container.get("state") == "running" and str(container.get("status")).endswith("(healthy)")
        for container in composition.get("containers", [])
    )


def tls_listener_is_ready(origin):
    endpoint = urlsplit(origin)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    # This handshake checks routing only. The inference client independently
    # appraises the connected peer before sending any credentials or input.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((endpoint.hostname, endpoint.port or 443), timeout=5) as connection:
            with context.wrap_socket(connection, server_hostname=endpoint.hostname):
                return True
    except OSError:
        return False


def infer(deployment, platform_policy, label, model, results):
    from agent.tee_inference_client import run_verified_tee_inference
    from tee_inference.protocol.v1 import decode_manifest, decode_request

    output = results.directory / label
    output.mkdir()
    os.environ.update(
        AGENT_TOOL_RECEIPT_DIR=str(output / "tool-receipts"),
        RATLS_ALLOWED_PLATFORM_MEASUREMENTS=json.dumps(platform_policy),
        TRANSPARENCY_INDEX_PATH=str(output / "transparency-index.json"),
    )
    answer = run_verified_tee_inference(
        index=0,
        expected_image_digest=deployment["image"],
        evidence_path=str(output / "evidence.cbor"),
        timeout_seconds=90,
    )
    bundle = cbor2.loads(Path(answer["evidence_path"]).read_bytes())
    manifest = decode_manifest(bundle[9])
    answer["input_tensor_sha256"] = hashlib.sha256(decode_request(bundle[2])[4]).hexdigest()
    results.write(label + "-inference.json", answer)
    results.check(label + "_verified", answer["ok"])
    results.check(label + "_quote_appraised", answer["verification"]["dcap_collateral_verified"])
    results.check(label + "_published", answer["stage"], "verified-and-transparency-logged")
    results.check(
        label + "_scitt_receipt_verified",
        answer["transparency_log"]["status"],
        "registered-and-receipt-verified",
    )
    results.check(label + "_scitt_tls_verified", answer["transparency_log"]["development_tls"], False)
    results.check(label + "_model_cid_matches_ledger", manifest[5][4], model["model"])
    results.check(label + "_model_round_matches_ledger", manifest[5][3], model["model_round"])
    return answer


def run(deployment, platform_policy, output, *, keys_only=False):
    context = {key: deployment[key] for key in ("name", "app_id", "compose_hash", "image", "participant")}
    expected_round = deployment.get("expected_model_round", 1)
    context.update(platform="phala", model_source="encrypted-bootstrap" if expected_round == 1 else "encrypted-trained-model")
    scenario = "kms-worker-restart" if keys_only else "kms-resumed-inference"
    if not keys_only:
        context["sample_index"] = 0
    results = Results(output, Condition(scenario, context))
    private = load_profile()
    for key in (
        "AGENT_POP_SIGNING_SEED",
        "SELLO_TOKEN_ISSUER_SIGNING_SEED",
        "SELLO_OWNER_HPKE_PRIVATE_KEY",
        "SELLO_SERVICE_REGISTRY",
    ):
        os.environ[key] = private[key]
    os.environ.update(
        TEE_TRANSPORT_MODE="ratls",
        EXPECTED_CHAIN_ID="31337",
        EXPECTED_RUNTIME_RPC_URL=deployment["rpc_url"],
        EXPECTED_GM_STORAGE_ADDRESS=deployment["gm_storage"],
        TEE_INFERENCE_PARTICIPANT_ADDRESS=deployment["participant"],
        EXPECTED_DEVICE_REGISTRY_ADDRESS=deployment["kms"]["registry"],
        TEE_INFERENCE_IMAGE_DIGEST=deployment["image"],
        SCITT_URL=deployment["scitt_url"],
        SELLO_LOG_URLS=deployment["scitt_url"],
        SCITT_DEVELOPMENT="0",
        SCITT_GATEWAY_CA_BOOTSTRAP="auto",
        SCITT_TRANSPARENT_STATEMENT_PATH=str(results.directory / "statements" / "statement.cose"),
    )
    signer = tempfile.TemporaryDirectory(prefix="kms-restart-scitt-")
    os.environ["SCITT_SIGNER_DIR"] = signer.name
    chain = Chain(
        SimpleNamespace(gm_storage_address=deployment["gm_storage"], rpc_url=deployment["rpc_url"]),
        Budget(1800),
    )
    api = PhalaLifecycle(private["PHALA_CLOUD_API_KEY"])
    worker = deployment["cvm_id"]
    try:
        metadata = api.request("GET", f"/cvms/{worker}")
        for field in ("name", "app_id", "compose_hash"):
            results.check("worker_" + field, metadata[field], deployment[field])
        results.check("registry_chain", chain.connect()["chain_id"], 31337)
        wait_for(lambda: chain.round_flag("roundCompleted", 0), 600, "Bootstrap publication unavailable")
        before_model = chain.finalized()
        results.check("expected_encrypted_publication_round", before_model["model_round"], expected_round)
        results.write("publication.json", before_model)
        before_receiver = receiver(chain, deployment)
        results.check("before_receiver_registered", before_receiver["authorized"])
        results.observe("registered_receiver_origin", before_receiver["origin"])
        before_keys = admitted_fingerprints(
            deployment["kms"], deployment["participant"], deployment["app_id"]
        )
        results.check("four_admitted_public_keys", sorted(before_keys), ["action", "air", "rsa", "sello"])
        before_release = release_count(deployment)
        results.observe("completed_releases_before_restart", before_release)
        if not keys_only:
            measured = api.request("GET", f"/cvms/{worker}/compose_file")
            worker_env = yaml.safe_load(measured["docker_compose_file"])["services"]["dfl-worker"][
                "environment"
            ]
            results.check("worker_scitt_development_disabled", worker_env["SCITT_DEVELOPMENT"], "0")
            results.check("worker_scitt_origin", worker_env["SCITT_URL"], deployment["scitt_url"])
            wait_for(lambda: worker_is_healthy(api, worker), 240, "Worker container did not become healthy")
            wait_for(
                lambda: tls_listener_is_ready(before_receiver["origin"]),
                240,
                "Worker TLS listener unavailable",
            )
            before = infer(deployment, platform_policy, "before", before_model, results)
        start = time.monotonic()
        api.power(worker, "stop", timeout=360)
        results.observe("worker_cvm_stopped", True)
        api.power(worker, "start", timeout=360)
        results.observe("worker_cvm_started", True)
        wait_for(lambda: release_count(deployment) > before_release, 480, "Restored release unavailable")
        results.check("one_new_kms_release", release_count(deployment), before_release + 1)
        results.data["timings_seconds"]["stop_start_and_release"] = time.monotonic() - start
        metadata = api.request("GET", f"/cvms/{worker}")
        for field in ("app_id", "compose_hash"):
            results.check("restarted_worker_" + field, metadata[field], deployment[field])
        wait_for(
            lambda: worker_is_healthy(api, worker),
            240,
            "Restarted worker container did not become healthy",
        )
        results.check("restarted_worker_container_healthy", True)
        results.check("registered_receiver_unchanged", receiver(chain, deployment), before_receiver)
        after_keys = admitted_fingerprints(deployment["kms"], deployment["participant"], deployment["app_id"])
        results.check("four_public_keys_unchanged", after_keys, before_keys)
        results.check("finalized_publication_unchanged", chain.finalized(), before_model)
        if not keys_only:
            wait_for(
                lambda: tls_listener_is_ready(before_receiver["origin"]),
                240,
                "Worker TLS listener unavailable after restart",
            )
            after = infer(deployment, platform_policy, "after", before_model, results)
            results.check("fresh_inference_job", after["job_id"] != before["job_id"])
            results.check(
                "fresh_attested_session",
                after["verification"]["ratls_session_id"] != before["verification"]["ratls_session_id"],
            )
            results.check("before_sample_index", before["sample_index"], context["sample_index"])
            results.check("after_sample_index", after["sample_index"], context["sample_index"])
            results.check("same_input_tensor", after["input_tensor_sha256"], before["input_tensor_sha256"])
            results.check(
                "same_model_manifest",
                after["verification"]["manifest_sha256"],
                before["verification"]["manifest_sha256"],
            )
            results.check("same_prediction", after["probabilities"], before["probabilities"])
            results.check(
                "fresh_scitt_receipt",
                after["transparency_log"]["transaction_id"] != before["transparency_log"]["transaction_id"],
            )
        results.data["status"] = "PASS"
    except CheckFailed as error:
        results.data["status"] = "FAIL"
        results.data["errors"].append(str(error))
    except (Exception, KeyboardInterrupt) as error:
        results.data["errors"].append(f"{type(error).__name__}: {error}")
        results.observe(
            "exception_frames",
            [
                f"{Path(frame.filename).name}:{frame.lineno} {frame.name}"
                for frame in traceback.extract_tb(error.__traceback__)
            ],
        )
    finally:
        results.save()
        api.close()
        chain.close()
        signer.cleanup()
    print(results.data["status"], len(results.data["checks"]), "checks", flush=True)
    return 0 if results.data["status"] == "PASS" else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deployment", type=Path, required=True)
    parser.add_argument("--platform-policy", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--keys-only", action="store_true")
    arguments = parser.parse_args()
    sys.exit(
        run(
            json.loads(arguments.deployment.read_text()),
            json.loads(arguments.platform_policy.read_text()),
            arguments.output,
            keys_only=arguments.keys_only,
        )
    )
