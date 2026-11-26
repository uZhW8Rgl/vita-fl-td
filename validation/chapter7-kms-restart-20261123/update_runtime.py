"""Replace the legacy platform tuple on the existing, explicitly authorised test runtime."""

from __future__ import annotations

import hashlib
import json
import os

import yaml
from deploy_worker import ARCHIVE, HERE, ROOT, load_profile
from phala.github_state import GitHubState
from transport_security.attestation import parse_tdx_quote

from vita_fl_td.phala_lifecycle import PhalaLifecycle, encrypt_environment

RUNTIME_NAME = "master-thesis-contract-runtime-phala"


def main():
    proof = (HERE / "approved-platform-verification.json").read_bytes()
    results = json.loads(proof)
    approved = json.loads((HERE / "platform-verification.json").read_text())
    assert hashlib.sha256(proof).hexdigest() == approved["verification_result_sha256"]
    assert results["is_valid"] and all(
        results["details"][key] for key in ("quote_verified", "os_image_hash_verified", "event_log_verified")
    )
    evidence = json.loads((HERE / "approved-platform-input.json").read_text())
    vm = json.loads(evidence["vm_config"])
    cert_quote = bytes.fromhex(evidence["quote"])
    # The platform API certificate includes material after its signed Quote V4.
    # Extract fields from the verified quote section. Service appraisal is unchanged.
    end = 636 + int.from_bytes(cert_quote[632:636], "little")
    measured = parse_tdx_quote(cert_quote[:end])
    fields = {key: measured[key].hex() for key in ("mrtd", "rtmr0", "rtmr1", "rtmr2")}
    assert fields == approved["measurements"] and vm["image"] == "dstack-dev-0.5.15"
    policy = json.loads((ARCHIVE / "service-policy.json").read_text())
    manifest = json.loads((ARCHIVE / "runtime-profile.json").read_text())
    raw_manifest = json.dumps(manifest, separators=(",", ":"), ensure_ascii=False).encode()
    assert hashlib.sha256(raw_manifest).hexdigest() == policy["composeHash"]
    credentials = load_profile()
    state = GitHubState.from_environment(ROOT / "vita-fl/phala", {**os.environ, **credentials})
    if state.file("deployment-lock.json") is not None:
        raise RuntimeError("Another deployment is active")
    remote = state.remote_state()[1]
    records = [
        instance["attributes"]
        for resource in remote["resources"]
        if resource["type"] == "phala_app" and resource["name"] == "contract_runtime"
        for instance in resource["instances"]
    ]
    assert len(records) == 1 and records[0]["app_id"].removeprefix("app_") == policy["appId"][2:]
    environment = dict(records[0]["env"])
    assert set(environment) == set(manifest["allowed_envs"]) - {"KEY_SERVICE_TRUST_POLICY"}
    policy["platformMeasurements"] = [fields]
    environment["KEY_SERVICE_TRUST_POLICY"] = json.dumps(policy, separators=(",", ":"), sort_keys=True)
    api = PhalaLifecycle(credentials["PHALA_CLOUD_API_KEY"])
    try:
        inventory = api.request("GET", "/cvms/paginated?page=1&page_size=100")["items"]
        item = next(
            item
            for item in inventory
            if item["name"] == RUNTIME_NAME and item["app_id"] == policy["appId"][2:]
        )
        current = api.request("GET", f"/cvms/{item['id']}")
        assert current["status"] == "stopped" and not current["in_progress"]
        assert current["compose_hash"] == policy["composeHash"]
        assert current["os"]["name"] == vm["image"]
        assert current["os"]["os_image_hash"].removeprefix("0x") == vm["os_image_hash"]
        assert api.request("GET", f"/cvms/{item['id']}/compose_file") == manifest
        key = api.request("GET", f"/kms/{current['kms_type']}/pubkey/{current['app_id']}")
        ordered = {name: environment[name] for name in manifest["allowed_envs"]}
        reply = api.client.patch(
            f"/cvms/{item['id']}/envs",
            json={
                "encrypted_env": encrypt_environment(ordered, key["public_key"]),
                "env_keys": list(ordered),
            },
        )
        if not reply.is_success:
            message = reply.json().get("message", "")
            raise RuntimeError(f"Phala environment update returned HTTP {reply.status_code}: {message[:175]}")
        ctrl = yaml.safe_load(manifest["docker_compose_file"])["services"]["control-api"]["environment"]
        record = {
            "name": item["name"],
            "cvm_id": item["id"],
            "app_id": item["app_id"],
            "compose_hash": policy["composeHash"],
            "kms_origin": policy["origin"],
            "gateway": current["gateway"]["base_domain"],
            "rpc_url": ctrl["DYNAMIC_WORKER_RPC_URL"],
            "kubo_api": ctrl["DYNAMIC_WORKER_KUBO_API_URL"],
            "kubo_gateway": ctrl["DYNAMIC_WORKER_KUBO_GATEWAY_URL"],
            "scitt_url": ctrl["DYNAMIC_WORKER_SELLO_SCITT_URL"],
            "registry": ctrl["DYNAMIC_WORKER_EXPECTED_DEVICE_REGISTRY_ADDRESS"],
            "gm_storage": ctrl["DYNAMIC_WORKER_EXPECTED_GM_STORAGE_ADDRESS"],
            "aggregator": ctrl["DYNAMIC_WORKER_EXPECTED_AGGREGATOR_ADDRESS"],
            "medical_signer_registry": ctrl["DYNAMIC_WORKER_EXPECTED_MEDICAL_SIGNER_REGISTRY_ADDRESS"],
            "agent_pop_registry": ctrl["DYNAMIC_WORKER_AGENT_POP_REGISTRY"],
            "worker_image": approved["worker_image"],
            "os_image": vm["image"],
        }
        for name, data in (("service-policy.json", policy), ("runtime-deployment.json", record)):
            (HERE / name).write_text(json.dumps(data, indent=2) + "\n")
        print("Replaced the old tuple with the verified dstack-dev 0.5.15 measurements.", flush=True)
        current = api.request("GET", f"/cvms/{item['id']}")
        if current["status"] == "stopped" and not current["in_progress"]:
            api.request("POST", f"/cvms/{item['id']}/start")
            print("Started the existing evaluation runtime.", flush=True)
        else:
            print("Runtime after environment update:", current["status"], current["in_progress"], flush=True)
    finally:
        api.close()


if __name__ == "__main__":
    os.umask(0o077)
    main()
