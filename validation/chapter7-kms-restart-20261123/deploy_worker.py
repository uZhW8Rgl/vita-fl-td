"""Provision one dedicated inference worker against the evaluation runtime."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import httpx
import yaml
from eth_abi import encode
from eth_account import Account
from eth_utils import keccak, to_checksum_address

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "vita-fl"), str(ROOT / "vita-fl-td/src")]

from key_service.render_worker import IndentedSafeDumper, render  # noqa: E402
from phala.deploy import read_environment  # noqa: E402

from vita_fl_td.clients import Budget, Chain  # noqa: E402
from vita_fl_td.phala_lifecycle import PhalaLifecycle, encrypt_environment  # noqa: E402

NAME = "chapter7-kms-restart-worker-20261123"
RETRY_NAME = "chapter7-kms-restart-worker-v2-20261123"
SCITT_NAME = "chapter7-kms-restart-worker-scitt-20261123"
ARCHIVE = HERE.parent / "chapter7-attested-service-20261021"
BASE = (
    HERE.parent
    / "chapter7-live-followup-20261014/native-inference_worker_policy_app_compose_b64-reference.json"
)


def load_profile():
    return read_environment(
        *(ROOT / "vita-fl" / name for name in (".env", ".env.shared", ".env.phala.anvil"))
    )


def send(chain, account, contract, signature, types, values):
    nonce = int(chain.rpc("eth_getTransactionCount", [account.address, "pending"]), 16)
    price = int(chain.rpc("eth_gasPrice", []), 16)
    data = keccak(text=signature)[:4] + encode(types, values)
    signed = account.sign_transaction(
        {"chainId": 31337, "nonce": nonce, "gas": 300000, "gasPrice": price, "to": contract, "data": data}
    )
    tx_hash = chain.rpc("eth_sendRawTransaction", ["0x" + signed.raw_transaction.hex()])
    for _ in range(30):
        receipt = chain.rpc("eth_getTransactionReceipt", [tx_hash])
        if receipt:
            if int(receipt["status"], 16) != 1:
                raise RuntimeError("Worker policy transaction reverted")
            return tx_hash
        time.sleep(1)
    raise TimeoutError("Worker policy transaction receipt missing")


def worker_manifest(image, policy, settings, runtime, participant, *, patched_bootstrap=False):
    baseline = json.loads(BASE.read_text())
    compose = yaml.safe_load(baseline["docker_compose_file"])
    worker = compose["services"]["dfl-worker"]
    worker["image"] = image
    names = {
        "KUBO_API": "kubo_api",
        "KUBO_GATEWAY": "kubo_gateway",
        "EXPECTED_DEVICE_REGISTRY_ADDRESS": "registry",
        "EXPECTED_AGGREGATOR_ADDRESS": "aggregator",
        "EXPECTED_GM_STORAGE_ADDRESS": "gm_storage",
        "EXPECTED_MEDICAL_SIGNER_REGISTRY_ADDRESS": "medical_signer_registry",
        "SCITT_URL": "scitt_url",
        "AGENT_POP_REGISTRY": "agent_pop_registry",
    }
    worker["environment"].update({key: runtime[source] for key, source in names.items()})
    worker["environment"].update(
        ACCOUNT_ADDRESS=participant,
        PKI_DNS_NAME="",
        PUBLIC_IP="",
        TEE_INFERENCE_ORIGIN="",
        RPC_URL=settings["rpcUrl"],
        EXPECTED_RUNTIME_RPC_URL=settings["rpcUrl"],
        SCITT_DEVELOPMENT="0",
        SCITT_GATEWAY_CA_BOOTSTRAP="auto",
        WORKER_COUNT="1",
        ROUND="1",
        DFL_EVALUATION_GATE_URL="",
        DFL_EVALUATION_GATE_RUN_ID="",
    )
    baseline["name"] = RETRY_NAME if patched_bootstrap else NAME
    if patched_bootstrap:
        launcher = (ROOT / "vita-fl/dfl/node_server/dist/runtime_keys.js").read_bytes()
        server = (ROOT / "vita-fl/dfl/node_server/dist/server.js").read_text()
        if b"void initializeFromEnvironment().catch" not in launcher:
            raise ValueError("Compile the corrected Worker launcher first")
        if "import { getAuthorizedDevices, snapshotRegisteredRunRoster, isRunParticipant }" not in server:
            raise ValueError("Compile the corrected bootstrap module first")
        worker["command"] = [
            "/bin/bash",
            "-c",
            "set -eo pipefail; printf %s '"
            + base64.b64encode(launcher).decode()
            + "' | base64 -d > /dfl/node_server/dist/runtime_keys.js"
            "; sed -i 's/import { snapshotRegisteredRunRoster, isRunParticipant }/"
            "import { getAuthorizedDevices, snapshotRegisteredRunRoster, isRunParticipant }/' "
            "/dfl/node_server/dist/server.js"
            "; grep -q '^import { getAuthorizedDevices, snapshotRegisteredRunRoster, isRunParticipant }' "
            "/dfl/node_server/dist/server.js"
            "; PYTHONPATH=/ python3 -c 'import key_service.verify_service'"
            "; exec /dfl/start_node_neural_network.sh",
        ]
    baseline["docker_compose_file"] = yaml.safe_dump(compose, sort_keys=False, width=20000)
    result = json.loads(
        render(
            json.dumps(baseline, separators=(",", ":")),
            origin=policy["origin"],
            policy=settings["policy"],
            service_id=settings["serviceId"],
            service_trust_policy=policy,
        )
    )
    if patched_bootstrap:
        result["docker_compose_file"] = yaml.dump(
            yaml.safe_load(result["docker_compose_file"]),
            Dumper=IndentedSafeDumper,
            sort_keys=False,
            width=20000,
        ).replace("  participant-key-state: null", "  participant-key-state:")
    return result


def main(policy_path, image, output, *, patched_bootstrap=False, runtime_path=None):
    if not re.fullmatch(r"ghcr\.io/uzhw8rgl/master-thesis-dfl-worker@sha256:[a-f0-9]{64}", image):
        raise ValueError("A digest-pinned VITA-FL worker image is required")
    if output.exists():
        raise ValueError("Use a fresh deployment record")
    policy = json.loads(policy_path.read_text())
    values = load_profile()
    runtime = json.loads((runtime_path or HERE / "runtime-deployment.json").read_text())
    historical_runtime = runtime["name"] == "master-thesis-contract-runtime-phala"
    if not historical_runtime and not runtime["name"].startswith("chapter7-kms-restart-runtime-"):
        raise ValueError("An explicitly selected experiment runtime is required")
    if historical_runtime:
        historical_policy = json.loads((ARCHIVE / "service-policy.json").read_text())
        if any(
            policy[key] != historical_policy[key]
            for key in ("appId", "composeHash", "origin", "serviceImage")
        ):
            raise ValueError("The existing lab runtime differs from its archived identity")
    if (
        policy["appId"] != "0x" + runtime["app_id"]
        or policy["origin"] != runtime["kms_origin"]
        or policy["composeHash"] != runtime["compose_hash"]
    ):
        raise ValueError("Runtime identity differs from the dedicated deployment")
    settings = (
        httpx.get(policy["origin"] + "/v2/config", timeout=20, follow_redirects=False)
        .raise_for_status()
        .json()
    )
    if settings.get("protocol") != "onchain-v3" or settings.get("completedAdmissions") != 0:
        raise RuntimeError("An empty onchain-v3 evaluation instance is required")
    settings.update(runtimeAppId=runtime["app_id"], rpcUrl=runtime["rpc_url"])
    participant = Account.from_key(values["W0_PRIVATE_KEY"])
    gm = runtime["gm_storage"]
    chain = Chain(SimpleNamespace(gm_storage_address=gm, rpc_url=settings["rpcUrl"]), Budget(300))
    api = PhalaLifecycle(values["PHALA_CLOUD_API_KEY"])
    try:
        inventory = api.request("GET", "/cvms/paginated?page=1&page_size=100")["items"]
        name = SCITT_NAME if runtime_path else RETRY_NAME if patched_bootstrap else NAME
        if any(item["name"] == name for item in inventory):
            raise ValueError("The dedicated worker name is already in use")
        current = api.request("GET", f"/cvms/{runtime['cvm_id']}")
        if (
            current["status"] != "running"
            or current["app_id"] != runtime["app_id"]
            or current["name"] != runtime["name"]
            or current["compose_hash"] != runtime["compose_hash"]
        ):
            raise RuntimeError("Runtime is not running")
        if chain.connect()["device_registry"].lower() != settings["registry"].lower():
            raise ValueError("Different registry and KMS chains")
        registry = to_checksum_address(settings["registry"])
        owner = chain.call(registry, "owner()", ["address"])[0]
        administrator = next(
            account
            for key, value in values.items()
            if re.fullmatch(r"W[0-9]+_PRIVATE_KEY", key)
            if (account := Account.from_key(value)).address.lower() == owner.lower()
        )
        if chain.call(registry, "admissionPolicyLocked()", ["bool"])[0]:
            raise RuntimeError("The runtime already has a locked admission policy")
        manifest = worker_manifest(
            image, policy, settings, runtime, participant.address, patched_bootstrap=patched_bootstrap
        )
        manifest["name"] = name
        issuer_key = values["SELLO_TOKEN_ISSUER_PUBLIC_KEY"]
        environment = {"PRIVATE_KEY": values["W0_PRIVATE_KEY"], "SELLO_TOKEN_ISSUER_PUBLIC_KEY": issuer_key}
        manifest["allowed_envs"] = sorted(environment)
        default_tproxy = manifest.pop("tproxy_enabled", None)
        digest = bytes.fromhex(image.rsplit(":", 1)[1])
        response = api.client.post(
            "/cvms",
            json={
                "name": name,
                "instance_type": "tdx.small",
                "disk_size": 20,
                "node": current["node_info"]["name"],
                "image": "dstack-0.5.12",
                "kms": "PHALA",
                "listed": False,
                "env_keys": list(environment),
                "compose_file": manifest,
            },
        )
        if not response.is_success:
            detail = response.json().get("message", "")
            raise RuntimeError(
                f"Phala Worker provisioning returned HTTP {response.status_code}: {detail[:250]}"
            )
        provision = response.json()
        candidates = [manifest, {**manifest, "tproxy_enabled": default_tproxy}]
        canonical = next(
            (
                data
                for candidate in candidates
                if hashlib.sha256(
                    data := json.dumps(
                        dict(sorted(candidate.items())), separators=(",", ":"), ensure_ascii=False
                    ).encode()
                ).hexdigest()
                == provision["compose_hash"]
            ),
            None,
        )
        if canonical is None:
            raise RuntimeError("Provisioning returned a different canonical Compose hash")
        role = chain.call(registry, "workerPolicyHash(bytes)", ["bytes32"], [canonical], ["bytes"])[0]
        current_digest = chain.call(registry, "expectedWorkerImageDigest()", ["bytes32"])[0]
        if current_digest != digest:
            old_image = json.loads((ARCHIVE / "images.json").read_text())["worker"]
            if not historical_runtime or current_digest != bytes.fromhex(old_image.rsplit(":", 1)[1]):
                raise ValueError("Unexpected existing Worker image digest")
            send(
                chain, administrator, registry, "setExpectedWorkerImageDigest(bytes32)", ["bytes32"], [digest]
            )
        send(
            chain,
            administrator,
            registry,
            "setWorkerPolicyHashAllowed(bytes32,bool)",
            ["bytes32", "bool"],
            [role, True],
        )
        chain.call(
            registry, "validateKmsCompose(bytes)", ["bytes32", "bytes32", "bytes32"], [canonical], ["bytes"]
        )
        request = {
            "compose_hash": provision["compose_hash"],
            "app_id": provision["app_id"],
            "encrypted_env": encrypt_environment(environment, provision["app_env_encrypt_pubkey"]),
            "env_keys": list(environment),
        }
        if provision.get("token"):
            request["token"] = provision["token"]
        created = api.request("POST", "/cvms", request)
        output.write_text(
            json.dumps(
                {
                    "name": name,
                    "cvm_id": str(created["id"])
                    if str(created["id"]) != "0"
                    else "app_" + provision["app_id"],
                    "app_id": provision["app_id"],
                    "compose_hash": provision["compose_hash"],
                    "participant": participant.address,
                    "image": image,
                    "gm_storage": gm,
                    "rpc_url": settings["rpcUrl"],
                    "control_url": f"https://{urlsplit(settings['rpcUrl']).hostname.replace('-8545.', '-8091.')}",
                    "scitt_url": runtime["scitt_url"],
                    "kms": settings,
                    "kms_origin": policy["origin"],
                    "runtime_cvm_id": current["id"],
                },
                indent=2,
            )
            + "\n"
        )
        print("Provisioned dedicated worker", name, flush=True)
    finally:
        api.close()
        chain.close()


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=Path)
    parser.add_argument("image")
    parser.add_argument("output", type=Path)
    parser.add_argument("--patched-bootstrap", action="store_true")
    parser.add_argument("--runtime", type=Path)
    args = parser.parse_args()
    main(
        args.policy,
        args.image,
        args.output,
        patched_bootstrap=args.patched_bootstrap,
        runtime_path=args.runtime,
    )
