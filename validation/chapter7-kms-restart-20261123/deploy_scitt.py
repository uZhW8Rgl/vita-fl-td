"""Provision an isolated SCITT log with certificate distribution for the experiment."""

from __future__ import annotations

import hashlib
import json
import os
import re
from urllib.parse import urlsplit

import yaml
from deploy_worker import ARCHIVE, HERE, ROOT, load_profile

from vita_fl_td.phala_lifecycle import PhalaLifecycle, encrypt_environment

NAME = "chapter7-kms-restart-scitt-20261123"


def compact(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def main():
    master_path = HERE / "runtime-deployment.json"
    runtime = json.loads(master_path.read_text())
    manifest = json.loads((ARCHIVE / "runtime-profile.json").read_text())
    base = yaml.safe_load(manifest["docker_compose_file"])["services"]["transparency-log"]
    bootstrap = (ROOT / "vita-fl/transparency_log/bootstrap.py").read_text()
    assert "${" not in bootstrap
    base["entrypoint"] = ["tini", "--", "python3", "-c", bootstrap]
    base["ports"] = ["8000:8000", "8002:8002"]
    base["environment"]["SCITT_PUBLIC_URL"] = "${SCITT_PUBLIC_URL}"
    base["volumes"] = ["scitt-trust:/run/scitt-trust"]
    base["healthcheck"]["test"] = [
        "CMD-SHELL",
        "test -s /run/scitt-trust/service-cert.pem && curl -fsS --cacert "
        "/run/scitt-trust/service-cert.pem https://127.0.0.1:8000/node/network",
    ]
    manifest.update(
        name=NAME,
        allowed_envs=["SCITT_PUBLIC_URL"],
        docker_compose_file=yaml.safe_dump(
            {"services": {"transparency-log": base}, "volumes": {"scitt-trust": None}}, sort_keys=False
        ),
    )
    manifest = dict(sorted(manifest.items()))
    default_tproxy = manifest.pop("tproxy_enabled", None)
    api = PhalaLifecycle(load_profile()["PHALA_CLOUD_API_KEY"])
    try:
        inventory = api.request("GET", "/cvms/paginated?page=1&page_size=100")["items"]
        if any(item["name"] == NAME for item in inventory):
            raise RuntimeError("An experiment SCITT CVM already exists")
        existing = api.request("GET", f"/cvms/{runtime['cvm_id']}")
        assert existing["app_id"] == runtime["app_id"] and existing["name"] == runtime["name"]
        provision_response = api.client.post(
            "/cvms",
            json={
                "name": NAME,
                "instance_type": "tdx.small",
                "disk_size": 20,
                "node": existing["node_info"]["name"],
                "image": runtime["os_image"],
                "kms": "PHALA",
                "listed": False,
                "env_keys": manifest["allowed_envs"],
                "compose_file": manifest,
            },
        )
        if not provision_response.is_success:
            details = provision_response.json()
            raise RuntimeError(
                f"Phala log provisioning returned HTTP {provision_response.status_code}: {details.get('message')}"
            )
        provision = provision_response.json()
        app = provision["app_id"].removeprefix("0x")
        assert re.fullmatch(r"[a-f0-9]{40}", app) and app != runtime["app_id"]
        expected_hash = provision["compose_hash"]
        candidates = [
            manifest,
            dict(sorted({**manifest, "tproxy_enabled": default_tproxy}.items())),
        ]
        if not any(
            hashlib.sha256(compact(item).encode()).hexdigest() == expected_hash for item in candidates
        ):
            print("Provision response fields:", sorted(provision), flush=True)
            raise RuntimeError("Different canonical log Compose hash")
        gateway = runtime["gateway"]
        origin = f"https://{app}-8000s.{gateway}"
        assert urlsplit(origin).hostname.endswith(".phala.network")
        request = {
            "compose_hash": expected_hash,
            "app_id": app,
            "env_keys": manifest["allowed_envs"],
            "encrypted_env": encrypt_environment(
                {"SCITT_PUBLIC_URL": origin}, provision["app_env_encrypt_pubkey"]
            ),
        }
        if provision.get("token"):
            request["token"] = provision["token"]
        created = api.request("POST", "/cvms", request)
        record = {
            "name": NAME,
            "app_id": app,
            "cvm_id": str(created["id"]) if str(created["id"]) != "0" else "app_" + app,
            "origin": origin,
            "certificate_url": f"https://{app}-8002.{gateway}/service-cert.pem",
            "compose_hash": expected_hash,
        }
        (HERE / "log-deployment.json").write_text(json.dumps(record, indent=2) + "\n")
        runtime["scitt_url"] = origin
        master_path.write_text(json.dumps(runtime, indent=2) + "\n")
        print("Dedicated SCITT log created:", record["cvm_id"], flush=True)
    finally:
        api.close()


if __name__ == "__main__":
    os.umask(0o077)
    main()
