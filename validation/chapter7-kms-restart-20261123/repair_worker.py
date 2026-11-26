"""Apply the reviewed launcher build to this campaign's unregistered Worker."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from types import SimpleNamespace

import httpx
import yaml
from deploy_worker import HERE, NAME, ROOT, load_profile, send
from eth_account import Account
from eth_utils import to_checksum_address
from key_service.render_worker import IndentedSafeDumper

from vita_fl_td.clients import Budget, Chain
from vita_fl_td.phala_lifecycle import PhalaLifecycle


def main():
    path = HERE / "worker-deployment.json"
    deployment = json.loads(path.read_text())
    if deployment["name"] != NAME or deployment.get("non_login_shell"):
        raise ValueError("The intended dedicated Worker is required")
    if (
        httpx.get(deployment["kms_origin"] + "/v2/config", timeout=10)
        .raise_for_status()
        .json()["completedAdmissions"]
    ):
        raise ValueError("Changing a Worker requires the initial, empty campaign")
    source = ROOT / "vita-fl/dfl/node_server/dist/runtime_keys.js"
    launcher = source.read_bytes()
    if b"void initializeFromEnvironment().catch" not in launcher:
        raise ValueError("The corrected launcher must be compiled first")
    encoded = base64.b64encode(launcher).decode()
    profile = load_profile()
    chain = Chain(
        SimpleNamespace(gm_storage_address=deployment["gm_storage"], rpc_url=deployment["rpc_url"]),
        Budget(420),
    )
    api = PhalaLifecycle(profile["PHALA_CLOUD_API_KEY"])
    try:
        cvm_id = deployment["cvm_id"]
        metadata = api.request("GET", f"/cvms/{cvm_id}")
        if any(metadata[k] != deployment[k] for k in ("name", "app_id", "compose_hash")):
            raise ValueError("Worker identity changed")
        registry = to_checksum_address(deployment["kms"]["registry"])
        if chain.call(registry, "admissionPolicyLocked()", ["bool"])[0]:
            raise ValueError("The admission policy is already locked")
        owner = chain.call(registry, "owner()", ["address"])[0]
        administrator = next(
            account
            for name, value in profile.items()
            if re.fullmatch(r"W[0-9]+_PRIVATE_KEY", name)
            if (account := Account.from_key(value)).address.lower() == owner.lower()
        )
        manifest = api.request("GET", f"/cvms/{cvm_id}/compose_file")
        compose = yaml.safe_load(manifest["docker_compose_file"])
        worker = compose["services"]["dfl-worker"]
        if set(compose["services"]) != {"dfl-worker"} or worker["image"] != deployment["image"]:
            raise ValueError("Worker image differs from the agreed reference")
        worker["command"] = [
            "/bin/bash",
            "-c",
            "set -eo pipefail; printf %s '"
            + encoded
            + "' | base64 -d > /dfl/node_server/dist/runtime_keys.js"
            "; PYTHONPATH=/ python3 -c 'import key_service.verify_service'"
            "; exec /dfl/start_node_neural_network.sh",
        ]
        manifest["docker_compose_file"] = yaml.dump(
            compose, Dumper=IndentedSafeDumper, sort_keys=False, width=20000
        ).replace("  participant-key-state: null", "  participant-key-state:")
        canonical = json.dumps(
            dict(sorted(manifest.items())), separators=(",", ":"), ensure_ascii=False
        ).encode()
        candidate = api.request(
            "POST",
            f"/cvms/{cvm_id}/compose_file/provision",
            {**manifest, "update_env_vars": False},
        )
        expected = hashlib.sha256(canonical).hexdigest()
        if candidate["compose_hash"] != expected or candidate["app_id"] != deployment["app_id"]:
            raise ValueError("Provisioning differs from the reviewed Worker identity")
        role = chain.call(registry, "workerPolicyHash(bytes)", ["bytes32"], [canonical], ["bytes"])[0]
        if not chain.call(registry, "allowedWorkerPolicyHashes(bytes32)", ["bool"], [role], ["bytes32"])[0]:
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
        api.request(
            "PATCH",
            f"/cvms/{cvm_id}/compose_file",
            {"compose_hash": expected, "update_env_vars": False},
        )
        previous = (
            "worker-deployment-before-path-fix.json"
            if deployment.get("launcher_sha256")
            else "worker-deployment-initial.json"
        )
        (HERE / previous).write_text(path.read_text())
        deployment.update(
            compose_hash=expected, launcher_sha256=hashlib.sha256(launcher).hexdigest(), non_login_shell=True
        )
        path.write_text(json.dumps(deployment, indent=2) + "\n")
        print("Corrected launcher provisioned in the dedicated Worker's measured Compose.", flush=True)
    finally:
        api.close()
        chain.close()


if __name__ == "__main__":
    os.umask(0o077)
    main()
