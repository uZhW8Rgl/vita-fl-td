"""Bounded official Phala operations for explicitly owned evaluation applications."""

from __future__ import annotations

import json
import os
import secrets
import time
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def encrypt_environment(values, public_key):
    """Same public X25519/AES-GCM wire format as the installed dstack SDK."""
    ephemeral = X25519PrivateKey.generate()
    shared = ephemeral.exchange(
        X25519PublicKey.from_public_bytes(bytes.fromhex(public_key.removeprefix("0x")))
    )
    nonce = secrets.token_bytes(12)
    raw = json.dumps({"env": [{"key": key, "value": value} for key, value in values.items()]}).encode()
    return (
        ephemeral.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        + nonce
        + AESGCM(shared).encrypt(nonce, raw, None)
    ).hex()


class PhalaLifecycle:
    def __init__(self, api_key, *, client=None):
        if not api_key:
            raise ValueError("Phala API key required")
        self.client = client or httpx.Client(
            base_url="https://cloud-api.phala.com/api/v1",
            headers={"X-API-Key": api_key, "X-Phala-Version": "2026-01-21"},
            timeout=40,
            follow_redirects=False,
        )

    def request(self, method, path, value=None):
        reply = self.client.request(method, path, json=value)
        if not 200 <= reply.status_code < 300:
            raise RuntimeError(f"Phala {method} {path}: HTTP {reply.status_code}")
        return reply.json() if reply.content else None

    def create(self, name, compose, environment, *, image="dstack-dev-0.5.9", region="US-WEST-1"):
        if not name.startswith("chapter7-"):
            raise ValueError("Only chapter7- evaluation names can be created")
        provision = self.request(
            "POST",
            "/cvms",
            {
                "name": name,
                "instance_type": "tdx.small",
                "disk_size": 20,
                "region": region,
                "image": image,
                "kms": "PHALA",
                "listed": False,
                "env_keys": list(environment),
                "compose_file": compose,
            },
        )
        encrypted = encrypt_environment(environment, provision["app_env_encrypt_pubkey"])
        commit = {
            "compose_hash": provision["compose_hash"],
            "app_id": provision["app_id"],
            "encrypted_env": encrypted,
            "env_keys": list(environment),
        }
        if provision.get("token"):
            commit["token"] = provision["token"]
        created = self.request("POST", "/cvms", commit)
        cvm_id = str(created["id"])
        if cvm_id == "0":
            cvm_id = "app_" + provision["app_id"]
        return cvm_id, provision["app_id"]

    def update(self, cvm_id, compose):
        self.wait_idle(cvm_id, expected="running")
        current = self.request("GET", f"/cvms/{cvm_id}/compose_file")
        if current["docker_compose_file"] == compose["docker_compose_file"]:
            return False
        provision = self.request(
            "POST", f"/cvms/{cvm_id}/compose_file/provision", {**compose, "update_env_vars": False}
        )
        self.request(
            "PATCH",
            f"/cvms/{cvm_id}/compose_file",
            {"compose_hash": provision["compose_hash"], "update_env_vars": False},
        )
        self.wait_idle(cvm_id, expected="running", timeout=600)
        return True

    def update_with_environment(self, identity, compose, environment):
        """Update an explicitly pinned deployment, encrypting values for its KMS."""
        cvm_id = identity["cvm_id"]
        metadata = self.request("GET", f"/cvms/{cvm_id}")
        if any(metadata.get(field) != identity[field] for field in ("app_id", "name")):
            raise ValueError("Deployment identity changed before environment update")
        if set(environment) != set(compose["allowed_envs"]):
            raise ValueError("Environment does not cover the measured allowed key set")
        self.wait_idle(cvm_id)
        provision = self.request(
            "POST", f"/cvms/{cvm_id}/compose_file/provision", {**compose, "update_env_vars": True}
        )
        if provision.get("app_id") != identity["app_id"]:
            raise ValueError("Provisioning changed the pinned application identity")
        key = self.request("GET", f"/kms/{metadata['kms_type']}/pubkey/{identity['app_id']}")
        encrypted = encrypt_environment(environment, key["public_key"])
        if provision.get("compose_unchanged") is True:
            # The compose endpoint rejects a no-op manifest update. The
            # official envs endpoint updates values without changing the
            # existing allowed key set or measured application manifest.
            self.request(
                "PATCH",
                f"/cvms/{cvm_id}/envs",
                {
                    "encrypted_env": encrypted,
                    "env_keys": list(compose["allowed_envs"]),
                },
            )
            return
        self.request(
            "PATCH",
            f"/cvms/{cvm_id}/compose_file",
            {
                "compose_hash": provision["compose_hash"],
                "update_env_vars": True,
                "encrypted_env": encrypted,
                # Phala uses this order for the measured allowed_envs list.
                # Preserve the provisioned manifest even if the values dict
                # was assembled in a different insertion order.
                "env_keys": list(compose["allowed_envs"]),
            },
        )

    def wait_idle(self, cvm_id, *, expected=None, timeout=300):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            metadata = self.request("GET", f"/cvms/{cvm_id}")
            state = self.request("GET", f"/cvms/{cvm_id}/state").get("status")
            if metadata.get("in_progress") is False and (
                expected is None or (state == expected and metadata.get("status") == expected)
            ):
                return state
            time.sleep(2)
        raise TimeoutError("Phala operation/state transition unconfirmed")

    def power(self, cvm_id, command, *, timeout=300):
        if command not in {"stop", "start"}:
            raise ValueError("Only stop/start are supported")
        self.wait_idle(cvm_id, timeout=timeout)
        self.request("POST", f"/cvms/{cvm_id}/{command}")
        self.wait_idle(cvm_id, expected="stopped" if command == "stop" else "running", timeout=timeout)

    def close(self):
        self.client.close()


def manifest(image, *, role="0", domain="31337", startup=False, ephemeral=False):
    import yaml

    service = {
        "image": image,
        "restart": "always",
        "ports": ["8001:8001"],
        "volumes": ["/var/run/dstack.sock:/var/run/dstack.sock", "participant-key-state:/var/lib/vita-fl"],
        "environment": {
            "DOCKER": "phala",
            "EVALUATION_GATES_ENABLED": "true",
            "ACCOUNT_ADDRESS": "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
            "PRIVATE_KEY": "${PRIVATE_KEY}",
            "TEE_INFERENCE_ENABLED": role,
            "EXPECTED_CHAIN_ID": domain,
        },
    }
    if startup:
        service["command"] = ["node", "/evaluation/phala-key-probe/server.mjs"]

    class IndentedSafeDumper(yaml.SafeDumper):
        def increase_indent(self, flow=False, indentless=False):
            return super().increase_indent(flow, False)

    if ephemeral:
        service["volumes"] = ["/var/run/dstack.sock:/var/run/dstack.sock"]
        service["tmpfs"] = ["/run/vita-fl:size=16m,mode=0700"]
        service["environment"]["PARTICIPANT_KEY_PROVIDER"] = "ephemeral"
        service["environment"]["EVALUATION_ALL_KEYS"] = "true"
        service["environment"]["REGISTRY_ADDRESS"] = "0x5fbdb2315678afecb367f032d93f642f64180aa3"
        # The unmodified production parser supports this named volume. In this
        # dedicated fixture it retains test artifacts, never participant keys.
        service["volumes"].append("participant-key-state:/var/lib/vita-fl-fixtures")
    document = {"services": {"dfl-worker": service}}
    if not ephemeral:
        document["volumes"] = {"participant-key-state": {}}
    else:
        document["volumes"] = {"participant-key-state": {}}
    compose = yaml.dump(
        document,
        sort_keys=False,
        Dumper=IndentedSafeDumper,
    )
    compose = compose.replace("  participant-key-state: {}", "  participant-key-state:")
    return {
        "name": "chapter7-key-probe",
        "runner": "docker-compose",
        "manifest_version": 2,
        "docker_compose_file": compose,
        "allowed_envs": ["PRIVATE_KEY"],
        "kms_enabled": True,
        "gateway_enabled": True,
        "public_logs": False,
        "public_sysinfo": False,
        "public_tcbinfo": True,
        "storage_fs": "zfs",
    }


def wait_ready(url, token, *, seconds=600, previous_process=None):
    deadline = time.monotonic() + seconds
    with httpx.Client(timeout=15, follow_redirects=False) as client:
        while time.monotonic() < deadline:
            try:
                r = client.get(url + "/health")
                if r.status_code == 200 and r.json().get("ready") is True:
                    if previous_process is None or r.json().get("process_instance_id") != previous_process:
                        return r.json()
            except (httpx.HTTPError, ValueError):
                pass
            time.sleep(3)
    raise TimeoutError("Probe application readiness unconfirmed")


def admin(url, token, operation):
    with httpx.Client(timeout=30, follow_redirects=False, trust_env=False) as client:
        headers = {"Authorization": "Bearer " + token, "Connection": "close"}
        for attempt in range(3):
            try:
                reply = client.post(url + "/v1/evaluation/" + operation, headers=headers)
                reply.raise_for_status()
                return reply.json()
            except httpx.TransportError:
                if attempt == 2 or operation == "process-restart":
                    raise
                # A lost reset acknowledgement is ambiguous. Restore the
                # inside-TEE baseline before retrying deletion, never create a
                # replacement key or count an unconfirmed mutation as success.
                if operation == "state/reset":
                    admin(url, token, "state/restore")
                time.sleep(1)


def set_expected_image(configuration, image):
    """Only the explicit local experimental registry can be reconfigured."""
    from urllib.parse import urlsplit

    from eth_abi import encode
    from eth_utils import keccak

    rpc = configuration["rpc_url"]
    if urlsplit(rpc).hostname not in {"127.0.0.1", "localhost"} or not configuration.get(
        "policy_registry_only"
    ):
        raise ValueError("Owner image changes require the isolated local policy registry")
    data = (
        "0x"
        + (
            keccak(text="setExpectedWorkerImageDigest(bytes32)")[:4]
            + encode(["bytes32"], [bytes.fromhex(image.split("sha256:")[-1])])
        ).hex()
    )
    with httpx.Client(timeout=30) as client:
        reply = client.post(
            rpc,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "eth_sendTransaction",
                "params": [
                    {
                        "from": configuration["registry_owner"],
                        "to": configuration["registry"],
                        "data": data,
                        "gas": hex(1000000),
                    }
                ],
            },
        ).json()
        if "error" in reply:
            raise RuntimeError("Isolated registry image permission update failed")
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            receipt = (
                client.post(
                    rpc,
                    json={
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "eth_getTransactionReceipt",
                        "params": [reply["result"]],
                    },
                )
                .json()
                .get("result")
            )
            if receipt is not None:
                if receipt["status"] != "0x1":
                    raise RuntimeError("Isolated registry image permission reverted")
                return
            time.sleep(0.1)
        raise TimeoutError("Image permission transaction unconfirmed")


def operation(payload, *, restore=False):
    configuration = payload["configuration"]
    state = json.loads(Path(configuration["lifecycle_file"]).read_text())
    if not state["name"].startswith("chapter7-"):
        raise ValueError("Dedicated evaluation application required")
    token = os.environ[configuration["probe_token_env"]]
    api = PhalaLifecycle(os.environ["PHALA_CLOUD_API_KEY"])
    ephemeral = (
        payload.get("scenario") == "ephemeral-key-lifecycle"
        or configuration.get("ephemeral_workload", False) is True
    )

    def experiment_manifest(*args, **kwargs):
        return manifest(*args, **kwargs, ephemeral=ephemeral)

    name = payload["case"]
    try:
        metadata = api.request("GET", f"/cvms/{state['cvm_id']}")
        if metadata.get("name") != state["name"] or metadata.get("app_id") != state["app_id"]:
            raise ValueError("provider identity differs from owned evaluation application")
        if restore:
            if name == "cvm_restart":
                status = api.wait_idle(state["cvm_id"])
                if status == "stopped":
                    api.power(state["cvm_id"], "start")
                wait_ready(state["origin"], token)
            if name == "process_restart":
                wait_ready(state["origin"], token)
            if name in {
                "baseline",
                "approved_workload",
                "approved_image",
                "unapproved_image",
                "different_image",
                "different_startup",
                "wrong_role",
                "wrong_domain",
            }:
                set_expected_image(configuration, state["images"]["approved-a"])
                old = wait_ready(state["origin"], token)["process_instance_id"]
                changed = api.update(state["cvm_id"], experiment_manifest(state["images"]["approved-a"]))
                wait_ready(state["origin"], token, previous_process=old if changed else None)
            if name == "missing_sealed_state":
                admin(state["origin"], token, "state/restore")
            return {"schema_version": 1, "restored": True, "case": name, "challenge": payload["challenge"]}
        if name in {"baseline", "approved_workload"}:
            set_expected_image(configuration, state["images"]["approved-a"])
            old = wait_ready(state["origin"], token)["process_instance_id"]
            changed = api.update(state["cvm_id"], experiment_manifest(state["images"]["approved-a"]))
            wait_ready(state["origin"], token, previous_process=old if changed else None)
        elif name == "process_restart":
            old = admin(state["origin"], token, "process-restart")["process_instance_id"]
            wait_ready(state["origin"], token, previous_process=old)
        elif name == "cvm_restart":
            api.power(state["cvm_id"], "stop")
            api.power(state["cvm_id"], "start")
            wait_ready(state["origin"], token)
        elif name == "missing_sealed_state":
            admin(state["origin"], token, "state/backup")
            admin(state["origin"], token, "state/reset")
        elif name in {
            "approved_image",
            "unapproved_image",
            "different_image",
            "different_startup",
            "wrong_role",
            "wrong_domain",
        }:
            if not ephemeral:
                admin(state["origin"], token, "state/backup")
            old = wait_ready(state["origin"], token)["process_instance_id"]
            variant = (
                "approved-b"
                if name == "approved_image"
                else "unapproved"
                if name in {"unapproved_image", "different_image"}
                else "approved-a"
            )
            if name == "approved_image":
                set_expected_image(configuration, state["images"][variant])
            api.update(
                state["cvm_id"],
                experiment_manifest(
                    state["images"][variant],
                    role="1" if name == "wrong_role" else "0",
                    domain="31338" if name == "wrong_domain" else "31337",
                    startup=name == "different_startup",
                ),
            )
            wait_ready(state["origin"], token, previous_process=old)
        elif name == "new_application":
            wait_ready(configuration["probe_url"].rsplit("/v1/", 1)[0], token)
        return {"schema_version": 1, "ready": True, "case": name, "challenge": payload["challenge"]}
    finally:
        api.close()


def main():
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare", "restore"])
    args = parser.parse_args()
    import sys

    print(json.dumps(operation(json.load(sys.stdin), restore=args.action == "restore")))


if __name__ == "__main__":
    main()
