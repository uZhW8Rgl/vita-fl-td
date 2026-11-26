"""Real same-app image replacement for the optional independent key service.

Run with SMA/SMEW. Only newly created chapter7-broker-* CVMs are managed.
No fixture mode: authenticated hardware evidence is required for every case.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import yaml
from eth_abi import decode, encode
from eth_keys import keys
from eth_utils import keccak

from .phala_lifecycle import PhalaLifecycle, manifest, wait_ready
from .results import CheckFailed, Results


@dataclass
class Config:
    vita_repo: str
    settings_file: str
    policy_file: str
    state_file: str
    service_url: str
    original_image: str
    replacement_image: str
    os_image: str = "dstack-0.5.12"
    region: str = "US-WEST-1"
    scenario: str = "attested-key-service"
    protocol: str = "online-v1"
    context: dict = field(default_factory=dict)
    service_trust_policy_file: str | None = None

    def validate(self):
        if self.protocol not in {"online-v1", "onchain-v2", "onchain-v3"}:
            raise ValueError("Explicit supported key-service protocol required")
        if self.protocol == "onchain-v3" and not self.service_trust_policy_file:
            raise ValueError("Independent service trust policy required")
        for value in (self.original_image, self.replacement_image):
            if not re.fullmatch(r"ghcr\.io/uzhw8rgl/master-thesis-dfl-worker@sha256:[a-f0-9]{64}", value):
                raise ValueError("Explicit published test-image digest required")
        if self.original_image == self.replacement_image:
            raise ValueError("Distinct original and replacement images required")
        if urlsplit(self.service_url).scheme != "https":
            raise ValueError("HTTPS key service required")


def document(config, settings, image, participant):
    app = manifest(image)
    app["name"] = "chapter7-broker-key-probe"
    spec = yaml.safe_load(app["docker_compose_file"])
    worker = spec["services"]["dfl-worker"]
    worker["tmpfs"] = ["/run/vita-fl:size=16m,mode=0700"]
    worker["environment"].update(
        ACCOUNT_ADDRESS=participant,
        REGISTRY_ADDRESS=settings["registry"],
        PARTICIPANT_KEY_PROVIDER="broker",
        SELLO_SERVICE_KEY_PROVIDER="broker",
        KEY_SERVICE_URL=config.service_url,
        KEY_SERVICE_POLICY=settings["policy"],
        KEY_SERVICE_ID=settings["serviceId"],
    )
    if config.protocol in {"onchain-v2", "onchain-v3"}:
        worker["environment"].update(KEY_SERVICE_PROTOCOL=config.protocol, RPC_URL=settings["rpcUrl"])
        if config.protocol == "onchain-v3":
            trust = json.loads(Path(config.service_trust_policy_file).read_text())
            if trust["origin"] != config.service_url:
                raise ValueError("Service policy origin mismatch")
            worker["environment"]["KEY_SERVICE_TRUST_POLICY"] = json.dumps(
                trust, sort_keys=True, separators=(",", ":")
            )
        worker["command"] = ["node", "/evaluation/phala-broker-probe/server.mjs"]

        class IndentedDumper(yaml.SafeDumper):
            def increase_indent(self, flow=False, indentless=False):
                return super().increase_indent(flow, False)

        app["docker_compose_file"] = yaml.dump(spec, Dumper=IndentedDumper, sort_keys=False).replace(
            "  participant-key-state: null", "  participant-key-state:"
        )
    else:
        app["docker_compose_file"] = yaml.safe_dump(spec, sort_keys=False)
    return app


def rpc(settings, method, params):
    url = urlsplit(settings["rpcUrl"])
    if url.hostname not in {"127.0.0.1", "localhost", "::1"}:
        app_id = settings.get("runtimeAppId", "")
        if (
            not re.fullmatch(r"[a-f0-9]{40}", app_id)
            or url.scheme != "https"
            or not re.fullmatch(
                re.escape(app_id) + r"-8545\.dstack(?:-pha1?)?-prod[0-9]+\.phala\.network", url.hostname or ""
            )
            or method
            not in {"eth_chainId", "eth_getCode", "eth_call", "eth_getLogs", "eth_getTransactionReceipt"}
        ):
            raise ValueError("Explicit Phala Anvil identity and read-only method required")
    with httpx.Client(timeout=30, trust_env=False) as client:
        r = client.post(
            settings["rpcUrl"], json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        )
        r.raise_for_status()
        data = r.json()
    if data.get("id") != 1 or "error" in data:
        raise RuntimeError("Anvil request failed")
    return data["result"]


def authorise(settings, participant, app_id, compose_hash):
    if int(rpc(settings, "eth_chainId", []), 16) != 31337:
        raise ValueError("Anvil 31337 required")
    code = bytes.fromhex(rpc(settings, "eth_getCode", [settings["policy"], "latest"])[2:])
    if "0x" + keccak(code).hex() != settings["codeHash"]:
        raise ValueError("Policy code hash mismatch")
    administrator = rpc(settings, "eth_accounts", [])[0]
    call = keccak(text="authorise(address,address,bytes32)")[:4] + encode(
        ["address", "address", "bytes32"], [participant, "0x" + app_id, bytes.fromhex(compose_hash)]
    )
    tx = rpc(
        settings,
        "eth_sendTransaction",
        [{"from": administrator, "to": settings["policy"], "data": "0x" + call.hex(), "gas": "0x493e0"}],
    )
    receipt = None
    deadline = time.monotonic() + 30
    while receipt is None and time.monotonic() < deadline:
        receipt = rpc(settings, "eth_getTransactionReceipt", [tx])
        if receipt is None:
            time.sleep(0.2)
    if not receipt or int(receipt["status"], 16) != 1:
        raise RuntimeError("Anvil grant failed")
    return tx


def authorise_v2(config, participant, app_id, compose_hash, canonical):
    # The helper signs locally; the remote RPC never receives an unlocked-account request.
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", dir=Path(config.state_file).parent
    ) as document:
        json.dump(canonical, document)
        document.flush()
        result = subprocess.run(
            [
                "node",
                str(Path(config.vita_repo) / "key_service/grant_probe.mjs"),
                config.settings_file,
                document.name,
                participant,
                "0x" + app_id,
                compose_hash,
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=True,
        )
    return json.loads(result.stdout)["transactionHash"]


def admitted_fingerprints(settings, participant, app_id):
    from cryptography.hazmat.primitives import serialization

    call = keccak(text="identityFor(address,address)")[:4] + encode(
        ["address", "address"], [participant, "0x" + app_id]
    )
    result = rpc(settings, "eth_call", [{"to": settings["policy"], "data": "0x" + call.hex()}, "latest"])
    ((action, rsa, sello, air),) = decode(["(address,bytes,bytes32,bytes32)"], bytes.fromhex(result[2:]))
    public = serialization.load_der_public_key(rsa).public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return {
        "action": hashlib.sha256(action.lower().encode()).hexdigest(),
        "rsa": hashlib.sha256(public).hexdigest(),
        "sello": hashlib.sha256(sello).hexdigest(),
        "air": hashlib.sha256(air).hexdigest(),
    }


def identity(api, state):
    if not state["name"].startswith("chapter7-broker-"):
        raise ValueError("Dedicated evaluation deployment required")
    metadata = api.request("GET", f"/cvms/{state['cvm_id']}")
    if any(metadata.get(k) != state[k] for k in ("name", "app_id")):
        raise ValueError("Deployment identity mismatch")
    return metadata


def cleanup(api, state):
    identity(api, state)
    api.wait_idle(state["cvm_id"], timeout=600)
    api.request("DELETE", f"/cvms/{state['cvm_id']}")
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        remaining = api.request("GET", "/cvms")
        if not isinstance(remaining, list):
            raise ValueError("Cannot confirm cloud cleanup")
        if all(item.get("app_id") != state["app_id"] for item in remaining):
            return
        time.sleep(2)
    raise TimeoutError("Cloud deletion not confirmed")


def prepare(config, settings, api, token):
    path = Path(config.state_file)
    if path.exists():
        raise ValueError("Choose a fresh deployment state path")
    participant = (
        keys.PrivateKey(bytes.fromhex(token.removeprefix("0x"))).public_key.to_checksum_address().lower()
    )
    original = document(config, settings, config.original_image, participant)
    name = "chapter7-broker-" + secrets.token_hex(6)
    cvm_id, app_id = api.create(
        name, original, {"PRIVATE_KEY": token}, image=config.os_image, region=config.region
    )
    state = {
        "cvm_id": cvm_id,
        "app_id": app_id,
        "name": name,
        "participant": participant,
        "original": original,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2) + "\n")
    api.wait_idle(cvm_id, expected="running", timeout=900)
    metadata = identity(api, state)
    canonical = api.request("GET", f"/cvms/{cvm_id}/compose_file")
    if any(canonical.get(key) != value for key, value in original.items()):
        raise ValueError("Provisioned manifest differs from reviewed test document")
    state["canonical_original"] = canonical
    # The API returns the exact canonical measured Compose hash. Evidence later
    # checks that its bytes/manifest equal our independently reviewed document.
    state["original_compose_hash"] = metadata["compose_hash"]
    endpoints = metadata.get("endpoints", [])
    if isinstance(endpoints, list):
        candidates = [e.get("endpoint", e.get("url", "")) for e in endpoints if str(e.get("port")) == "8001"]
    else:
        candidates = []
    if not candidates:
        node = metadata.get("node_info") or {}
        suffix = node.get("name", "")
        if not re.fullmatch(r"prod[0-9]+", suffix):
            raise ValueError("Cannot identify the dedicated probe HTTPS gateway")
        candidates = [f"https://{app_id}-8001.dstack-pha-{suffix}.phala.network"]
    state["url"] = candidates[0].rstrip("/")
    state["authorisation_transaction"] = (
        authorise_v2(config, participant, app_id, state["original_compose_hash"], canonical)
        if config.protocol in {"onchain-v2", "onchain-v3"}
        else authorise(settings, participant, app_id, state["original_compose_hash"])
    )
    path.write_text(json.dumps(state, indent=2) + "\n")
    wait_ready(state["url"], token, seconds=900)
    return state


def appraise(evidence, challenge, *, config, state, image, claimed_hash=None):
    claims = json.loads(evidence["claims_json"])
    if claims != evidence["claims"] or claims.get("challenge") != challenge:
        raise ValueError("Fresh observation challenge required")
    sys.path.insert(0, config.vita_repo)
    from key_service.verify import deployment_bindings
    from transport_security.attestation import verify_quote_with_phala

    quote = bytes.fromhex(evidence["quote"].removeprefix("0x"))
    expected = hashlib.sha512(b"VITA-FL:broker-evaluation:v1\0" + evidence["claims_json"].encode()).digest()
    if verify_quote_with_phala(quote, expected).get("verified") is not True:
        raise ValueError("Hardware quote authentication required")
    events = evidence["event_log"]
    binding = deployment_bindings(
        quote, events if isinstance(events, str) else json.dumps(events), evidence["app_compose"]
    )
    app = json.loads(evidence["app_compose"])
    wanted = document(config, json.loads(Path(config.settings_file).read_text()), image, state["participant"])
    # Pin provider-added, measured startup code/flags too; do not ignore extras.
    wanted = {**state["canonical_original"], "docker_compose_file": wanted["docker_compose_file"]}
    if app != wanted or binding != {k: claims["context"][k] for k in ("appId", "composeHash")}:
        raise ValueError("Authenticated deployment/manifest mismatch")
    if (
        claims["context"]["appId"] != "0x" + state["app_id"]
        or claims.get("claimed_compose_hash") != claimed_hash
    ):
        raise ValueError("App identity or attack context mismatch")
    return claims


def observe(config, state, token, result, case, image, claimed_hash=None):
    challenge = secrets.token_hex(32)
    with httpx.Client(timeout=240, follow_redirects=False, trust_env=False) as client:
        r = client.post(
            state["url"] + "/observe",
            headers={"Authorization": "Bearer " + token},
            json={"challenge": challenge, "claimedComposeHash": claimed_hash},
        )
        r.raise_for_status()  # Outage/503 cannot be mistaken for a denied key.
        evidence = r.json()
    result.write(case + "-evidence.json", evidence)
    claims = appraise(evidence, challenge, config=config, state=state, image=image, claimed_hash=claimed_hash)
    result.observe(case, claims)
    return claims


def run(config, settings, api, token, result):
    state = json.loads(Path(config.state_file).read_text())
    identity(api, state)
    baseline = observe(config, state, token, result, "baseline", config.original_image)
    if config.protocol in {"onchain-v2", "onchain-v3"}:
        result.check(
            "baseline:on-chain four-key identity",
            baseline["fingerprints"],
            admitted_fingerprints(settings, state["participant"], state["app_id"]),
        )

    def service_proof(case, observation):
        if config.protocol != "onchain-v3":
            return
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", dir=result.directory) as public_input:
            json.dump(
                {
                    "proof": observation["service_attestation"],
                    "policy": json.loads(Path(config.service_trust_policy_file).read_text()),
                    "scope": {
                        k: settings[k] for k in ("chainId", "registry", "policy", "serviceId", "codeHash")
                    },
                },
                public_input,
            )
            public_input.flush()
            with open(public_input.name) as source:
                checked = subprocess.run(
                    ["node", str(Path(config.vita_repo) / "key_service/check_service_proof.mjs")],
                    stdin=source,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=True,
                    env={
                        **os.environ,
                        # The independent Node checker invokes python3 with a
                        # sanitised environment; use this driver's installed
                        # attestation dependencies, including in SMA runs.
                        "PATH": str(Path(sys.executable).parent) + os.pathsep + os.environ.get("PATH", ""),
                    },
                )
        result.check(case + ":independent service attestation", json.loads(checked.stdout)["verified"])

    def restored(case, value, previous=None):
        service_proof(case, value)
        result.check(case + ":release", value["key_release_denied"], False)
        result.check(case + ":four-key possession", value["key_possession_verified"])
        result.check(case + ":runtime keys", value["runtime_keys_present"])
        result.check(case + ":old RSA ciphertext", value["prior_ciphertext_decryptable"])
        result.check(
            case + ":four distinct fingerprints",
            sorted(value["fingerprints"]),
            sorted(["rsa", "action", "sello", "air"]),
        )
        if previous:
            result.check(case + ":same four keys", value["fingerprints"], baseline["fingerprints"])
            result.check(
                case + ":same sealed state", value["sealed_state_sha256"], baseline["sealed_state_sha256"]
            )
            result.check(
                case + ":new process", value["process_instance_id"] != previous["process_instance_id"]
            )

    try:
        restored("baseline", baseline)
        with httpx.Client(timeout=20, trust_env=False) as client:
            client.post(
                state["url"] + "/restart", headers={"Authorization": "Bearer " + token}
            ).raise_for_status()
        wait_ready(state["url"], token, previous_process=baseline["process_instance_id"])
        restarted = observe(config, state, token, result, "process_restart", config.original_image)
        restored("process_restart", restarted, baseline)
        identity(api, state)
        api.power(state["cvm_id"], "stop")
        api.power(state["cvm_id"], "start")
        wait_ready(state["url"], token, previous_process=restarted["process_instance_id"])
        rebooted = observe(config, state, token, result, "cvm_restart", config.original_image)
        restored("cvm_restart", rebooted, restarted)
        result.check("cvm_restart:new boot", rebooted["system_boot_id"] != restarted["system_boot_id"])
        identity(api, state)
        api.update(
            state["cvm_id"], document(config, settings, config.replacement_image, state["participant"])
        )
        wait_ready(state["url"], token, previous_process=rebooted["process_instance_id"])
        denied = observe(config, state, token, result, "image_replacement", config.replacement_image)
        forged = observe(
            config,
            state,
            token,
            result,
            "forged_measurement",
            config.replacement_image,
            state["original_compose_hash"],
        )
        for case, value in (("image_replacement", denied), ("forged_measurement", forged)):
            service_proof(case, value)
            result.check(
                case + ":explicit denial", value["key_release_denied"] and value["denial_http_status"] == 403
            )
            result.check(
                case + ":old ciphertext accessible",
                value["sealed_state_sha256"],
                baseline["sealed_state_sha256"],
            )
            result.check(case + ":no restored keys", value["runtime_keys_absent"])
            result.check(
                case + ":measured manifest changed",
                value["context"]["composeHash"] != baseline["context"]["composeHash"],
            )
        identity(api, state)
        api.update(state["cvm_id"], state["original"])
        wait_ready(state["url"], token, previous_process=denied["process_instance_id"])
        returned = observe(config, state, token, result, "original_restored", config.original_image)
        restored("original_restored", returned, denied)
        result.data["status"] = "PASS"
    finally:
        # A failed assertion or interrupt must not leave the attack image running.
        identity(api, state)
        api.wait_idle(state["cvm_id"], expected="running", timeout=600)
        api.update(state["cvm_id"], state["original"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["prepare", "run", "cleanup"])
    parser.add_argument("--config", required=True)
    parser.add_argument("--output", default=".")
    args = parser.parse_args()
    config = Config(**yaml.safe_load(Path(args.config).read_text()))
    config.validate()
    api = PhalaLifecycle(os.environ["PHALA_CLOUD_API_KEY"])
    result = None
    try:
        if args.operation == "cleanup":
            cleanup(api, json.loads(Path(config.state_file).read_text()))
            return 0
        settings = json.loads(Path(config.settings_file).read_text())
        policy = json.loads(Path(config.policy_file).read_text())
        os.environ["RATLS_ALLOWED_PLATFORM_MEASUREMENTS"] = json.dumps(
            policy["allowed_platform_measurements"]
        )
        token = os.environ["VITA_BROKER_PROBE_PRIVATE_KEY"]
        if args.operation == "prepare":
            prepare(config, settings, api, token)
        else:
            result = Results(Path(args.output), config)

            def cancelled(*_):
                raise KeyboardInterrupt()

            signal.signal(signal.SIGTERM, cancelled)
            run(config, settings, api, token, result)
    except BaseException as error:
        if result is None:
            raise
        result.data["status"] = (
            "FAIL"
            if isinstance(error, CheckFailed)
            else "TIMEOUT"
            if isinstance(error, TimeoutError)
            else "ERROR"
        )
        result.data["errors"].append(type(error).__name__ + ": " + str(error))
    finally:
        api.close()
        if result:
            result.save()
            with zipfile.ZipFile(
                result.directory / "run-artifacts.zip", "w", zipfile.ZIP_DEFLATED
            ) as archive:
                for file in result.directory.iterdir():
                    if file.suffix in {".json", ".jsonl", ".xml"}:
                        archive.write(file, file.name)
    return int(result is not None and result.data["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
