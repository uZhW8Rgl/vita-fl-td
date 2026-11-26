"""Run the standard SMEW/SMA cases on the updated Chapter 7 deployment."""

from __future__ import annotations

import argparse
import base64
from contextlib import ExitStack, contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
from urllib.parse import urlsplit

import httpx
import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREVIOUS = HERE.parent / "chapter7-kms-restart-20261123"
sys.path[:0] = [str(ROOT / "vita-fl"), str(ROOT / "vita-fl-td/src"), str(PREVIOUS)]

from campaign_workspace import temporary_environment
from deploy_worker import load_profile
from vita_fl_td.cli import render
from vita_fl_td.config import SCENARIOS, load_config
from vita_fl_td.phala_lifecycle import PhalaLifecycle
from vita_fl_td.transparency_audit import public_keyset


AGENT_CASES = {"normal", "inference", "manipulation", "security"}


def service_urls(runtime):
    gateway = runtime["gateway"]
    app = runtime["app_id"]
    return (f"https://{app}-8091.{gateway}", f"https://{app}-8088.{gateway}")


def environment(profile):
    result = os.environ.copy()
    for key in ("CONTROL_ADMIN_TOKEN", "PHALA_CLOUD_API_KEY", "UI_BASIC_AUTH_USERNAME", "UI_BASIC_AUTH_PASSWORD"):
        result[key] = profile[key]
    result["PYTHONPATH"] = os.pathsep.join(
        str(ROOT / item) for item in ("SMEW", "sustainability-measurement-agent", "vita-fl", "vita-fl-td/src")
    )
    result.update(temporary_environment())
    result["PYTHONDONTWRITEBYTECODE"] = "1"
    result["SCITT_GATEWAY_CA_BOOTSTRAP"] = "auto"
    return result


def agent_netrc(directory, runtime, profile):
    def quote(value):
        if any(ord(char) < 32 for char in value):
            raise ValueError("Agent credential contains a control character")
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'

    host = urlsplit(service_urls(runtime)[1]).hostname
    username = quote(profile["UI_BASIC_AUTH_USERNAME"])
    password = quote(profile["UI_BASIC_AUTH_PASSWORD"])
    path = Path(directory) / "ui.netrc"
    path.touch(mode=0o600, exist_ok=False)
    path.write_text(f"machine {host} login {username} password {password}\n")
    return path


def wait_ready(runtime, profile, *, requires_clean_setup):
    api = PhalaLifecycle(profile["PHALA_CLOUD_API_KEY"])
    try:
        actual = api.request("GET", "/cvms/" + runtime["cvm_id"])
        if any(actual[k] != runtime[k] for k in ("name", "app_id", "compose_hash")):
            raise ValueError("Phala runtime differs from the recorded updated deployment")
    finally:
        api.close()
    control, _ = service_urls(runtime)
    deadline = time.monotonic() + 600
    with httpx.Client(
        timeout=10, headers={"Authorization": "Bearer " + profile["CONTROL_ADMIN_TOKEN"]}
    ) as client:
        while time.monotonic() < deadline:
            try:
                view = client.get(control + "/api/control/status").raise_for_status().json()["runtime"]
                if view.get("contract_initialized") and view.get("contract_admission_ready"):
                    if requires_clean_setup and (view.get("training_phase") != "setup"
                            or view.get("phala_workers", {}).get("deployed_worker_count") != 0):
                        raise RuntimeError("A clean test ledger and empty worker deployment are required")
                    kms = client.get(runtime["kms_origin"] + "/v2/config").raise_for_status().json()
                    if kms.get("protocol") == "onchain-v3":
                        return kms
            except (httpx.HTTPError, KeyError, ValueError):
                pass
            time.sleep(5)
    raise TimeoutError("The updated runtime or its attested KMS did not become ready")


def verify_key_service(runtime, settings, output, rollout):
    policy = json.loads((rollout / "proposed-update.json").read_text())["service_policy"]
    if policy["composeHash"] != runtime["compose_hash"] or policy["origin"] != runtime["kms_origin"]:
        raise ValueError("KMS proof policy does not match the reviewed runtime")
    nonce = secrets.token_hex(32)
    response = httpx.post(runtime["kms_origin"] + "/v3/attestation", json={"nonce": nonce}, timeout=25)
    response.raise_for_status()
    public = {
        "proof": {"nonce": nonce, "envelope": response.json()},
        "policy": policy,
        "scope": {name: settings[name] for name in ("chainId", "registry", "policy", "serviceId", "codeHash")},
    }
    env = {
        **os.environ,
        **temporary_environment(),
        "PATH": str(Path(sys.executable).parent) + os.pathsep + os.environ.get("PATH", ""),
    }
    command = [
        "/tmp/node-v24.18.0-linux-x64/bin/node",
        str(ROOT / "vita-fl/key_service/check_service_proof.mjs"),
    ]
    confirmed = subprocess.run(
        command, input=json.dumps(public), text=True, capture_output=True, timeout=70, env=env, check=True
    )
    if json.loads(confirmed.stdout).get("verified") is not True:
        raise RuntimeError("Independent KMS proof verification was not confirmed")
    output.mkdir(parents=True, exist_ok=True)
    (output / "kms-attestation.json").write_text(json.dumps(public, indent=2) + "\n")
    print("Independent KMS attestation verified", flush=True)


def driver_command(module, *arguments):
    roots = [str(ROOT / "vita-fl"), str(ROOT / "vita-fl-td/src")]
    launch = f"import runpy, sys; sys.path[:0] = {roots!r}; runpy.run_module({module!r}, run_name='__main__')"
    return [sys.executable, "-c", launch, *arguments]


@contextmanager
def metrics_proxy(runtime, profile, *, port=0):
    """Forward SMA's read-only Prometheus requests with UI credentials in memory."""
    _, ui = service_urls(runtime)
    prefix = ui + "/grafana/api/datasources/proxy/uid/Prometheus"
    auth = httpx.BasicAuth(profile["UI_BASIC_AUTH_USERNAME"], profile["UI_BASIC_AUTH_PASSWORD"])

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            return

        def do_GET(self):
            path = self.path.partition("?")[0]
            if path != "/" and (not path.startswith("/api/v1/") or ".." in path or "%" in path):
                self.send_error(404)
                return
            target = "/api/v1/status/flags" if path == "/" else self.path
            try:
                response = httpx.get(prefix + target, auth=auth, timeout=30)
            except httpx.HTTPError:
                self.send_error(502)
                return
            self.send_response(response.status_code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(response.content)

    with ThreadingHTTPServer(("127.0.0.1", port), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def audit_policy_for_deployment(runtime, profile, destination):
    _, ui = service_urls(runtime)
    response = httpx.get(
        ui + "/api/transparency/trust-anchors",
        auth=httpx.BasicAuth(profile["UI_BASIC_AUTH_USERNAME"], profile["UI_BASIC_AUTH_PASSWORD"]),
        timeout=30,
    )
    anchors = response.raise_for_status().json()
    if anchors["service_url"] != runtime["scitt_url"]:
        raise ValueError("The Agent's SCITT trust anchors belong to a different service")
    keys = public_keyset(anchors["scitt_keys_cbor_base64"])
    if hashlib.sha256(keys).hexdigest() != anchors["scitt_keys_sha256"]:
        raise ValueError("The Agent's advertised SCITT key-set digest differs")
    ref = HERE.parent / "chapter7-live-followup-20261014/repeat-audit-policy.json"
    policy = json.loads(ref.read_text())
    issuer = profile["SELLO_TOKEN_ISSUER_PUBLIC_KEY"]
    issuer = issuer if len(issuer) == 64 else base64.urlsafe_b64decode(issuer + "=" * (-len(issuer) % 4)).hex()
    policy.update(
        scitt_url=runtime["scitt_url"], scitt_service_url=anchors["service_url"],
        scitt_keys_cbor_base64=anchors["scitt_keys_cbor_base64"],
        scitt_keys_sha256=anchors["scitt_keys_sha256"],
        expected_runtime_rpc_url=runtime["rpc_url"],
        allowed_platform_measurements=json.loads((PREVIOUS / "worker-platform-policy.json").read_text()),
        token_issuer_public_key=issuer,
    )
    path = destination / "audit-policy.json"
    path.write_text(json.dumps(policy, indent=2) + "\n")
    return path


def case_config(runtime, name, reset, *, audit_policy=None, training_only=False):
    control, agent = service_urls(runtime)
    cfg = {
        "scenario": name,
        "control_url": control,
        "rpc_url": runtime["rpc_url"],
        "gm_storage_address": runtime["gm_storage"],
        "training": {
            "worker_count": 6, "client_limit": 5, "rounds": 5, "epoch": 1,
            # Leave room for the first epoch to import its dependencies and
            # initialize the model in a cold Phala Worker.
            "model_submission_deadline_ms": 120000,
        },
        "reset": reset, "scenario_timeout_seconds": 2100,
        "poll_seconds": 2, "verify_inference": False, "verify_worker_participation": True,
        "context": {
            "environment": "Phala, dstack-dev-0.5.15 runtime, onchain-v3 KMS",
            "runtime_compose_hash": runtime["compose_hash"], "worker_image": runtime["worker_image"],
            "control_api_image": runtime.get("control_api_image"),
            "agent_image": runtime.get("agent_image"),
            "contracts_image": runtime.get("contracts_image"),
            "kms_image": runtime.get("kms_image"),
        },
    }
    if name in {"early", "partial", "zero", "recovery"}:
        cfg["upload_gate"] = {"kind": "control"}
        cfg["allowed_clients"] = {"early": 5, "partial": 2, "zero": 0, "recovery": 2}[name]
    if name == "recovery":
        cfg["training"]["model_submission_deadline_ms"] = 180000
        cfg["faults"] = {
            "kind": "phala", "minimum_accepted_before_failure": 2,
            "transition_timeout": 360, "verify_former_authority": True,
        }
    if training_only:
        cfg["context"]["scope"] = "Training only; independent inference check is outstanding"
    if name in AGENT_CASES and not training_only:
        bridge_args = ["--agent-url", agent, "--scitt-url", runtime["scitt_url"], "--vita-repo", str(ROOT / "vita-fl")]
        if audit_policy:
            bridge_args.extend(["--audit-policy", str(audit_policy)])
        cfg["verify_inference"] = True
        cfg["inference"] = {
            "mode": "cloud-agent",
            "command": driver_command("vita_fl_td.cloud_agent_bridge", *bridge_args),
            "require_dcap": True, "timeout_seconds": 600,
            "expected_image_digest": runtime["worker_image"].split("@")[1],
            "transparency_audit": bool(audit_policy),
        }
        if name == "security":
            cfg["security"] = {
                "command": driver_command("vita_fl_td.security_bridge", *bridge_args),
                "timeout_seconds": 600,
            }
    return cfg


def run_case(runtime, profile, name, *, reset, root, prometheus, training_only=False):
    destination = root / name
    destination.mkdir(parents=True)
    runtime_env = environment(profile)
    audit_policy = None
    if name in AGENT_CASES and not training_only:
        audit_policy = audit_policy_for_deployment(runtime, profile, destination)
        owner_key = profile["SELLO_OWNER_HPKE_PRIVATE_KEY"]
        if len(owner_key) != 64:
            owner_key = base64.urlsafe_b64decode(owner_key + "=" * (-len(owner_key) % 4)).hex()
        runtime_env["SELLO_OWNER_HPKE_PRIVATE_KEY"] = owner_key
    config_path = destination / "config.yaml"
    config = case_config(runtime, name, reset, audit_policy=audit_policy, training_only=training_only)
    config_path.write_text(yaml.safe_dump(config, sort_keys=False))
    load_config(config_path)
    render(config_path, destination, prometheus)
    sma_path = destination / "sma.yaml"
    sma = yaml.safe_load(sma_path.read_text())
    runner = sma["sma"]["modules"]["subprocess"]["config"]
    arguments = shlex.split(runner["treatment_command"])[3:]
    runner["treatment_command"] = shlex.join(driver_command("vita_fl_td", *arguments))
    sma_path.write_text(yaml.safe_dump(sma, sort_keys=False))
    campaign = destination / "campaign.yaml"
    plan = yaml.safe_load(campaign.read_text())
    plan.update(campaign="vita-fl-phala-kms-" + name, axes={}, repetitions=1)
    campaign.write_text(yaml.safe_dump(plan, sort_keys=False))
    results = destination / "results"
    results.mkdir()
    sma_command = shlex.join([
        str(ROOT / "sustainability-measurement-agent/.venv/bin/python"),
        str(ROOT / "sustainability-measurement-agent/cli/main.py"), "run", "{config}",
    ])
    command = [
        str(ROOT / "SMEW/.venv/bin/python"), "-m", "smew", "run",
        "--campaign", str(campaign), "--workdir", str(results),
        "--command", sma_command, "--log-dir", str(results / "supervisor-logs"),
    ]
    with ExitStack() as resources, (destination / "smew-console.log").open("x") as log:
        if audit_policy is not None:
            directory = resources.enter_context(
                TemporaryDirectory(prefix="agent-auth-", dir=runtime_env["TMPDIR"])
            )
            runtime_env["NETRC"] = str(agent_netrc(directory, runtime, profile))
        return subprocess.run(
            command, cwd=ROOT / "SMEW", env=runtime_env, stdout=log, stderr=subprocess.STDOUT,
        ).returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", nargs="+", choices=SCENARIOS)
    parser.add_argument("--reset", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--rollout", type=Path, default=HERE)
    parser.add_argument("--training-only", action="store_true", help="Run normal without its inference check")
    options = parser.parse_args()
    if options.training_only and options.cases != ["normal"]:
        parser.error("--training-only applies only to a standalone normal case")
    runtime = json.loads((options.rollout / "updated-runtime.json").read_text())
    profile = load_profile()
    settings = wait_ready(
        runtime, profile, requires_clean_setup=options.cases[0] == "configuration" and not options.reset
    )
    verify_key_service(runtime, settings, options.output, options.rollout)
    status = 0
    with metrics_proxy(runtime, profile) as prometheus:
        for name in options.cases:
            print(f"{name} started", flush=True)
            code = run_case(runtime, profile, name, reset=options.reset, root=options.output.resolve(),
                            prometheus=prometheus, training_only=options.training_only)
            print(f"{name} ended with SMEW exit {code}", flush=True)
            status = status or code
            # A later mutating scenario may require a fresh ledger.
            if code and not options.reset:
                break
    return status


if __name__ == "__main__":
    sys.exit(main())
