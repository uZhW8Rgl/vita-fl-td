"""Create an isolated Phala ledger and KMS for the corrected inference Worker."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re

import yaml
from deploy_worker import ARCHIVE, BASE, HERE, IndentedSafeDumper, load_profile
from eth_account import Account
from key_service.verify_service import validate_policy

from vita_fl_td.phala_lifecycle import PhalaLifecycle, encrypt_environment

NAME = "chapter7-kms-restart-runtime-scitt-20261123"
SERVICES = ("anvil", "rpc-proxy", "ipfs", "smart-contracts", "key-service")
POLICY_ENV = "KEY_SERVICE_TRUST_POLICY"


def compact(document):
    return json.dumps(document, separators=(",", ":"), ensure_ascii=False)


def runtime_manifest(values, worker_image):
    archived = json.loads((ARCHIVE / "runtime-profile.json").read_text())
    previous = yaml.safe_load(archived["docker_compose_file"])
    services = {name: previous["services"][name] for name in SERVICES}
    contracts = services["smart-contracts"]["environment"]
    for key in ("DYNAMIC_WORKER_INVENTORY", "DYNAMIC_WORKER_INVENTORY_000"):
        del contracts[key]
    if Account.from_key(values["W0_PRIVATE_KEY"]).address.lower() != contracts["W0_ACCOUNT_ADDRESS"].lower():
        raise ValueError("The local test account differs from the archived Anvil owner")
    contracts["EXPECTED_WORKER_IMAGE"] = worker_image
    environment = {"ETH_WALLET_PRIVATE_KEY": values["W0_PRIVATE_KEY"]}
    for role in ("training", "inference"):
        key = f"{role.upper()}_WORKER_POLICY_APP_COMPOSE_B64"
        reference = BASE.with_name(f"native-{role}_worker_policy_app_compose_b64-reference.json")
        environment[key] = base64.b64encode(reference.read_bytes()).decode()
    volumes = {key: previous["volumes"][key] for key in ("evaluation-data", "runtime-logs")}
    manifest = {
        **archived,
        "name": NAME,
        "allowed_envs": sorted([*environment, POLICY_ENV]),
        "public_logs": False,
        "public_sysinfo": False,
        "docker_compose_file": yaml.dump(
            {"services": services, "volumes": volumes},
            Dumper=IndentedSafeDumper,
            sort_keys=False,
            width=20000,
        ),
    }
    return dict(sorted(manifest.items())), environment


def main():
    output = HERE / "resume-runtime-deployment.json"
    policy_output = HERE / "resume-service-policy.json"
    if output.exists() or policy_output.exists():
        raise ValueError("Recovery runtime already recorded")
    original = json.loads((HERE / "runtime-deployment.json").read_text())
    approved = json.loads((HERE / "service-policy.json").read_text())
    verified = json.loads((HERE / "platform-verification.json").read_text())
    log = json.loads((HERE / "log-deployment.json").read_text())
    values = load_profile()
    manifest, environment = runtime_manifest(values, original["worker_image"])
    tproxy = manifest.pop("tproxy_enabled")
    assert approved["platformMeasurements"] == [verified["measurements"]]
    api = PhalaLifecycle(values["PHALA_CLOUD_API_KEY"])
    try:
        inventory = api.request("GET", "/cvms/paginated?page=1&page_size=100")["items"]
        if any(item["name"] == NAME for item in inventory):
            raise ValueError("An isolated recovery runtime already exists")
        current = api.request("GET", f"/cvms/{original['cvm_id']}")
        assert all(current[key] == original[key] for key in ("name", "app_id", "compose_hash"))
        assert current["os"]["name"] == verified["os_image"]
        assert current["os"]["os_image_hash"].removeprefix("0x") == verified["published_os_image_hash"]
        gateway = current["gateway"]["base_domain"]
        assert re.fullmatch(r"[a-z0-9-]+\.phala\.network", gateway)
        response = api.client.post(
            "/cvms",
            json={
                "name": NAME,
                "instance_type": "tdx.small",
                "disk_size": 20,
                "node": current["node_info"]["name"],
                "image": original["os_image"],
                "kms": "PHALA",
                "listed": False,
                "env_keys": manifest["allowed_envs"],
                "compose_file": manifest,
            },
        )
        if not response.is_success:
            raise RuntimeError(
                f"Phala provision HTTP {response.status_code}: {response.json().get('message')}"
            )
        provision = response.json()
        app_id = provision["app_id"].removeprefix("0x")
        assert re.fullmatch(r"[a-f0-9]{40}", app_id) and app_id != original["app_id"]
        compose_hash = provision["compose_hash"]
        candidates = [manifest, dict(sorted({**manifest, "tproxy_enabled": tproxy}.items()))]
        if not any(hashlib.sha256(compact(item).encode()).hexdigest() == compose_hash for item in candidates):
            raise RuntimeError("Provisioned runtime manifest digest differs from the reviewed manifest")
        policy = validate_policy(
            {
                **approved,
                "appId": "0x" + app_id,
                "composeHash": compose_hash,
                "origin": f"https://{app_id}-19002.{gateway}",
            }
        )
        environment[POLICY_ENV] = compact(policy)
        ordered_env = {key: environment[key] for key in manifest["allowed_envs"]}
        commit = {
            "app_id": app_id,
            "compose_hash": compose_hash,
            "env_keys": list(ordered_env),
            "encrypted_env": encrypt_environment(ordered_env, provision["app_env_encrypt_pubkey"]),
        }
        if provision.get("token"):
            commit["token"] = provision["token"]
        created = api.request("POST", "/cvms", commit)
        identity = {
            **original,
            "name": NAME,
            "cvm_id": str(created["id"]) if str(created["id"]) != "0" else "app_" + app_id,
            "app_id": app_id,
            "compose_hash": compose_hash,
            "gateway": gateway,
            "kms_origin": policy["origin"],
            "rpc_url": f"https://{app_id}-8545.{gateway}",
            "kubo_api": f"https://{app_id}-5001.{gateway}",
            "kubo_gateway": f"https://{app_id}-8080.{gateway}",
            "scitt_url": log["origin"],
        }
        output.write_text(json.dumps(identity, indent=2) + "\n")
        policy_output.write_text(json.dumps(policy, indent=2) + "\n")
        print(f"Provisioned {NAME} ({identity['cvm_id']})", flush=True)
    finally:
        api.close()


if __name__ == "__main__":
    os.umask(0o077)
    main()
