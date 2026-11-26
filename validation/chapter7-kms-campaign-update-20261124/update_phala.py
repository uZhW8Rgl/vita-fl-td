"""Update the pinned Chapter 7 test runtime and both measured worker policies."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
VITA = ROOT / "vita-fl"
PREVIOUS = HERE.parent / "chapter7-kms-restart-20261123"
sys.path[:0] = [str(VITA), str(ROOT / "vita-fl-td/src"), str(PREVIOUS)]

from campaign_workspace import temporary_environment, work_directory
from control_api.phala_workers import controller_from_environment
from deploy_worker import ARCHIVE, IndentedSafeDumper, load_profile
from key_service.verify_service import validate_policy
from phala.github_state import GitHubState, StateError
from vita_fl_td.clients import Budget, Chain
from vita_fl_td.phala_lifecycle import PhalaLifecycle, encrypt_environment


MODULE = "phala/dynamic-workers"


def compact(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def read(path):
    return json.loads(path.read_text())


def write(path, value):
    with path.open("x") as report:
        report.write(json.dumps(value, indent=2) + "\n")


def validate_worker_provider():
    module = VITA / MODULE
    workspace = work_directory()
    scratch_root = workspace / "provider-reviewed-launch"
    scratch = scratch_root / MODULE
    scratch.mkdir(mode=0o700, parents=True, exist_ok=True)
    for source in (*module.glob("*.tf"), module / "worker-compose.tftpl", module / ".terraform.lock.hcl"):
        shutil.copyfile(source, scratch / source.name)
    launch_fixture = Path("smart_contracts/data/platform-prelaunch/v0.0.21.json")
    (scratch_root / launch_fixture).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(VITA / launch_fixture, scratch_root / launch_fixture)
    tf = VITA / "phala/bin/terraform"
    command = [str(tf), f"-chdir={scratch}"]
    # Terraform providers use Unix sockets. A deeply nested report directory
    # can exceed the OS socket path limit even when the provider is executable.
    with TemporaryDirectory(prefix="tf-", dir=workspace) as sockets:
        env = {
            **os.environ,
            **temporary_environment(sockets),
            "TF_CLI_CONFIG_FILE": "/dev/null",
            "TF_IN_AUTOMATION": "1",
        }
        if not (scratch / ".terraform/providers").is_dir():
            subprocess.run([*command, "init", "-backend=false", "-input=false", "-no-color"], env=env, check=True)
        subprocess.run([*command, "validate", "-no-color"], env=env, check=True)


def configure_agent(agent, log, worker_image):
    # The certificate comes from the separately pinned test log through its
    # WebPKI-verified gateway and must authenticate the TLS passthrough route.
    certificate = httpx.get(log["certificate_url"], timeout=20).raise_for_status().text
    trust = ssl.create_default_context(cadata=certificate)
    httpx.get(log["origin"], verify=trust, timeout=20)
    digest = hashlib.sha256(certificate.encode()).hexdigest()
    certificate_path = "/tmp/chapter7-scitt-ca.pem"
    agent["environment"].update(
        TEE_INFERENCE_IMAGE_DIGEST=worker_image.split("@")[1],
        SCITT_URL=log["origin"], SCITT_DEVELOPMENT="0",
        SCITT_CA_CERT=certificate_path, SELLO_LOG_URLS=log["origin"], AGENT_EVALUATION_ENABLED="true",
    )
    payload = base64.b64encode(certificate.encode()).decode()
    command = f"printf %s {shlex.quote(payload)} | base64 -d > {certificate_path}\n"
    agent["command"] = ["/bin/sh", "-ec", command + "exec " + shlex.join(agent["command"])]
    return digest


def private_runtime_values(profile, runtime, manifest):
    try:
        state = GitHubState.from_environment(VITA / "phala", {**os.environ, **profile})
    except StateError:
        snapshot = HERE.parent / "chapter7-security-20261013/recovery-runtime-env.private.json"
        values = read(snapshot)
        names = set(manifest["allowed_envs"]) - {"KEY_SERVICE_TRUST_POLICY"}
        if set(values) != names or values["ETH_WALLET_PRIVATE_KEY"] != profile["W0_PRIVATE_KEY"]:
            raise ValueError("Archived runtime credentials do not match the configured owner") from None
        check = names.intersection(profile) - {"SELLO_SERVICE_REGISTRY"}
        if any(values[name] != profile[name] for name in check):
            raise ValueError("Archived runtime credentials differ from the shared profile") from None
        return values
    if state.file("deployment-lock.json") is not None:
        raise RuntimeError("Another deployment is active")
    remote = state.remote_state()
    if remote is None:
        raise RuntimeError("Saved runtime environment is unavailable")
    candidates = [
        item["attributes"]
        for entry in remote[1]["resources"]
        if entry["type"] == "phala_app" and entry["name"] == "contract_runtime"
        for item in entry["instances"]
    ]
    if len(candidates) != 1 or candidates[0]["app_id"].removeprefix("app_") != runtime["app_id"]:
        raise ValueError("Saved runtime environment belongs to a different application")
    values = dict(candidates[0]["env"])
    if set(values) != set(manifest["allowed_envs"]) - {"KEY_SERVICE_TRUST_POLICY"}:
        raise ValueError("Saved environment differs from the pinned old manifest")
    return values


def role_references(template, control_environment, values):
    environment = {key: str(value) for key, value in control_environment.items()}
    for key, value in environment.items():
        ref = re.fullmatch(r"\$\{([A-Z0-9_]+)\}", value)
        if ref:
            environment[key] = values[ref[1]]
    with patch.dict(os.environ, environment, clear=True):
        controller = controller_from_environment()
    accounts = controller.selected_account_addresses(6)
    config = controller.runner.config.terraform_values()
    # Evaluate the same template and argument map used by the provider.
    scratch = work_directory() / "runtime-update"
    scratch.mkdir(mode=0o700, exist_ok=True)
    path = scratch / "worker-compose.tftpl"
    path.write_text(template)
    refs = {}
    for slot, label in ((0, "INFERENCE"), (1, "TRAINING")):
        cfg = {
            **config, "account_address": accounts[slot], "device_id": slot,
            "worker_count": len(accounts), "inference_enabled": slot == 0,
        }
        for name in ("train_images_src", "train_labels_src", "train_data_src"):
            cfg[name] = cfg[name].replace("-0.", f"-{slot}.")
        # Backend credentials and private participant keys never reach templatefile.
        parameters = set(re.findall(r"(?:\$\{|%\{ if\s+)([a-z][a-z0-9_]+)", template))
        parameters.discard("jsonencode")
        parameters.update(("agent_pop_registry", "key_service"))
        cfg = {key: cfg[key] for key in parameters}
        cfg["key_service"] = {"service_id": None, **cfg["key_service"]}
        args_path = scratch / "role.json"
        args_path.write_text(compact(cfg))
        expression = f"jsonencode(templatefile({compact(str(path))}, jsondecode(file({compact(str(args_path))}))))"
        terraform = VITA / "phala/bin/terraform"
        result = subprocess.run(
            [terraform, "console", "-no-color"], input=expression + "\n", text=True,
            capture_output=True, cwd=scratch, env={**os.environ, **temporary_environment()}, check=True,
        )
        docker = json.loads(json.loads(result.stdout))
        refs[label] = {
            "docker_compose_file": docker, "manifest_version": 2,
            "name": f"chapter7-{label.lower()}-policy", "runner": "docker-compose",
        }
    return refs


def policy_hashes(references, runtime):
    config = SimpleNamespace(rpc_url=runtime["rpc_url"], gm_storage_address=runtime["gm_storage"])
    chain = Chain(config, Budget(60))
    try:
        hashes = {
            role: chain.call(runtime["registry"], "workerPolicyHash(bytes)", ["bytes32"], [reference], ["bytes"])[0].hex()
            for role, reference in references.items()
        }
    finally:
        chain.close()
    if len(set(hashes.values())) != 2:
        raise ValueError("Training and inference policy hashes must be distinct")
    return hashes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--control-image", required=True)
    parser.add_argument("--worker-image", required=True)
    parser.add_argument("--agent-image")
    parser.add_argument("--contracts-image")
    parser.add_argument("--kms-image")
    parser.add_argument("--baseline", type=Path, default=HERE / "updated-runtime.json")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    for name, image, package in (
        ("control", args.control_image, "control-api"), ("worker", args.worker_image, "dfl-worker"),
        ("agent", args.agent_image, "agent"),
        ("contracts", args.contracts_image, "smart-contracts"),
        ("kms", args.kms_image, "dfl-worker"),
    ):
        if image is not None and not re.fullmatch(rf"ghcr\.io/uzhw8rgl/master-thesis-{package}@sha256:[a-f0-9]{{64}}", image):
            parser.error(f"--{name}-image requires a pinned digest")
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    validate_worker_provider()
    runtime = read(HERE / "runtime-deployment.json")
    previous_revision = args.baseline
    if previous_revision.is_file():
        recorded = read(previous_revision)
        if recorded.get("app_id") != runtime["app_id"] or any(
            field in recorded and recorded[field] != runtime[field] for field in ("name", "cvm_id")
        ):
            raise ValueError("A prior recorded revision belongs to a different runtime")
        runtime["compose_hash"] = recorded.get("compose_hash") or recorded["proposed_compose_hash"]
        runtime["kms_image"] = recorded.get("kms_image")
    log = read(HERE / "log-deployment.json")
    previous_policy = read(PREVIOUS / "service-policy.json")
    manifest = read(ARCHIVE / "runtime-profile.json")
    profile = load_profile()
    values = private_runtime_values(profile, runtime, manifest)
    api = PhalaLifecycle(profile["PHALA_CLOUD_API_KEY"])
    try:
        cvm = "/cvms/" + runtime["cvm_id"]
        current = api.request("GET", cvm)
        if any(current[k] != runtime[k] for k in ("name", "app_id", "compose_hash")):
            raise ValueError("Only the archived Chapter 7 runtime can be updated")
        actual_manifest = api.request("GET", cvm + "/compose_file")
        current_hash = hashlib.sha256(compact(dict(sorted(actual_manifest.items()))).encode()).hexdigest()
        if current.get("in_progress") or current["status"] not in {"running", "stopped", "error"}:
            raise RuntimeError("The pinned runtime must be idle before a rollout")
        if current_hash != runtime["compose_hash"]:
            raise RuntimeError("The baseline Compose differs from its recorded measurement")
        baseline_running = current["status"] == "running"

        compose = yaml.safe_load(manifest["docker_compose_file"])
        services = compose["services"]
        kms = services["key-service"]
        kms["image"] = args.kms_image or runtime.get("kms_image") or kms["image"]
        control = services["control-api"]
        control["image"] = args.control_image
        services["observability-init"]["image"] = args.control_image
        env = control["environment"]
        env.update(DYNAMIC_WORKER_IMAGE=args.worker_image, DYNAMIC_WORKER_KEY_SERVICE="${DYNAMIC_WORKER_KEY_SERVICE}",
                   DYNAMIC_WORKER_SELLO_SCITT_URL=log["origin"])
        node = current.get("node_info", {}).get("name")
        if not isinstance(node, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,62}", node):
            raise ValueError("The current runtime's physical node name is unavailable")
        env.pop("PHALA_NODE_ID", None)
        env["PHALA_NODE"] = node
        env.pop("TF_CLI_CONFIG_FILE", None)
        agent = services["agent"]
        if args.agent_image is not None:
            agent["image"] = args.agent_image
        ca_hash = configure_agent(agent, log, args.worker_image)
        contracts = services["smart-contracts"]
        if args.contracts_image is not None:
            contracts["image"] = args.contracts_image
        contracts["environment"]["EXPECTED_WORKER_IMAGE"] = args.worker_image
        template = (VITA / MODULE / "worker-compose.tftpl").read_text()
        if control["command"][-1].count("exec python control_api/server.py") != 1:
            raise ValueError("Unexpected Control API entrypoint")
        control["command"][-1] = "exec python control_api/server.py"
        manifest["allowed_envs"] = sorted([*manifest["allowed_envs"], "DYNAMIC_WORKER_KEY_SERVICE"])
        manifest["docker_compose_file"] = yaml.dump(
            compose, Dumper=IndentedSafeDumper, sort_keys=False, width=200000,
        )
        # Provisioning computes the proposed measurement. No new environment
        # or running workload changes until the validated commit further below.
        response = api.client.post(cvm + "/compose_file/provision", json={**manifest, "update_env_vars": True})
        if not response.is_success:
            body = response.json()
            message = body.get("message") or body.get("error") or body.get("detail") or str(list(body))
            if not isinstance(message, str):
                message = compact(message)
            for value in values.values():
                if isinstance(value, str) and len(value) > 12:
                    message = message.replace(value, "[redacted]")
            write(args.output / "provider-rejection.json", {"stage": "compose provisioning", "http_status": response.status_code,
                      "provider_message": message[:350], "control_api_image": args.control_image, "worker_image": args.worker_image})
            raise RuntimeError(f"Phala rejected the proposed Compose ({response.status_code}): {message[:350]}")
        provision = response.json()
        if provision["app_id"] != runtime["app_id"]:
            raise ValueError("Provisioning changed the pinned runtime identity")
        digest = provision["compose_hash"]
        variants = (manifest, {k: v for k, v in manifest.items() if k != "tproxy_enabled"})
        if not any(hashlib.sha256(compact(dict(sorted(v.items()))).encode()).hexdigest() == digest for v in variants):
            raise ValueError("Proposed Compose hash differs from the locally reviewed bytes")
        policy = validate_policy({**previous_policy, "composeHash": digest, "serviceImage": kms["image"]})
        values["KEY_SERVICE_TRUST_POLICY"] = compact(policy)
        settings = runtime["settings"]
        values["DYNAMIC_WORKER_KEY_SERVICE"] = compact({
            "origin": policy["origin"], "policy": settings["policy"],
            "trust_policy": compact(policy),
        })
        refs = {role: compact(reference).encode() for role, reference in role_references(template, env, values).items()}
        for role, reference in refs.items():
            values[f"{role}_WORKER_POLICY_APP_COMPOSE_B64"] = base64.b64encode(reference).decode()
        hashes = policy_hashes(refs, runtime) if baseline_running else {}
        if set(values) != set(manifest["allowed_envs"]):
            raise ValueError("Updated environment does not cover the measured key set")
        write(args.output / "proposed-update.json", {
            "app_id": runtime["app_id"], "old_compose_hash": runtime["compose_hash"],
            "proposed_compose_hash": digest, "service_policy": policy, "worker_image": args.worker_image,
            "control_api_image": args.control_image, "agent_image": agent["image"],
            "contracts_image": contracts["image"], "kms_image": kms["image"], "worker_policy_hashes": hashes,
            "worker_template_sha256": hashlib.sha256(template.encode()).hexdigest(),
            "agent_scitt_ca_sha256": ca_hash,
            "worker_node": node, "phala_provider": "0.3.0-beta.5",
        })
        if hashes:
            print("The chain parsed both reviewed Worker policies:", hashes, flush=True)
        if args.apply:
            key = api.request("GET", f"/kms/{current['kms_type']}/pubkey/{runtime['app_id']}")
            encrypted = encrypt_environment({k: values[k] for k in manifest["allowed_envs"]}, key["public_key"])
            api.request("PATCH", cvm + "/compose_file", {
                "compose_hash": digest, "update_env_vars": True,
                "encrypted_env": encrypted, "env_keys": manifest["allowed_envs"],
            })
            if not baseline_running:
                api.wait_idle(runtime["cvm_id"], timeout=300)
                if api.request("GET", cvm)["compose_hash"] != digest:
                    raise RuntimeError("The stopped runtime has a different measured Compose")
                api.power(runtime["cvm_id"], "start", timeout=620)
            else:
                api.wait_idle(runtime["cvm_id"], expected="running", timeout=620)
            updated = api.request("GET", cvm)
            if updated["compose_hash"] != digest:
                raise RuntimeError("Running runtime has a different measured Compose")
            hashes = policy_hashes(refs, runtime)
            write(args.output / "updated-runtime.json", {
                **runtime, "compose_hash": digest, "worker_image": args.worker_image,
                "control_api_image": args.control_image, "agent_image": agent["image"], "scitt_url": log["origin"],
                "contracts_image": contracts["image"],
                "kms_image": kms["image"],
                "worker_policy_hashes": hashes,
            })
            print("Runtime update confirmed", flush=True)
    finally:
        api.close()


if __name__ == "__main__":
    os.umask(0o077)
    main()
