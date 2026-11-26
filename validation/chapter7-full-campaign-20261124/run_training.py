"""Run the training scenarios serially on the dedicated Phala test runtime."""

import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

import yaml


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DEPLOYMENT = HERE.parent / "chapter7-kms-restart-20261123"
sys.path[:0] = [str(ROOT / "vita-fl"), str(ROOT / "vita-fl-td/src"), str(DEPLOYMENT)]

from campaign_workspace import temporary_environment
from deploy_worker import load_profile
from vita_fl_td.cli import render
from vita_fl_td.config import load_config
from vita_fl_td.phala_lifecycle import PhalaLifecycle


def run(scenario, *, reset):
    runtime = json.loads((DEPLOYMENT / "runtime-deployment.json").read_text())
    preflight = json.loads((HERE / "live-preflight.json").read_text())
    profile = load_profile()
    api = PhalaLifecycle(profile["PHALA_CLOUD_API_KEY"])
    try:
        actual = api.request("GET", "/cvms/" + runtime["cvm_id"])
    finally:
        api.client.close()
    for field in ("name", "app_id", "compose_hash"):
        if actual[field] != runtime[field]:
            raise SystemExit(f"Unexpected runtime {field}")
    if actual["status"] != "running":
        raise SystemExit("Test runtime is not running")

    environment = os.environ.copy()
    for name in ("CONTROL_ADMIN_TOKEN", "PHALA_CLOUD_API_KEY"):
        environment[name] = profile[name]
    environment["PYTHONPATH"] = os.pathsep.join(
        str(ROOT / name)
        for name in ("SMEW", "sustainability-measurement-agent", "vita-fl", "vita-fl-td/src")
    )
    environment.update(temporary_environment())
    environment["PYTHONDONTWRITEBYTECODE"] = "1"

    slot = HERE / ("live-" + scenario + ("-retry" if scenario == "normal" else ""))
    slot.mkdir()
    config_file = slot / "config.yaml"
    configuration = {
        "scenario": scenario,
        "control_url": preflight["control"]["root_url"],
        "rpc_url": runtime["rpc_url"],
        "gm_storage_address": runtime["gm_storage"],
        "training": {
            "worker_count": 6,
            "client_limit": 5,
            "rounds": 5,
            "epoch": 1,
            "model_submission_deadline_ms": 45000,
        },
        "reset": reset,
        "scenario_timeout_seconds": 1200,
        "poll_seconds": 2,
        "verify_inference": False,
        "verify_worker_participation": True,
        "context": {
            "environment": "Phala dstack-dev-0.5.15",
            "deployment": runtime["name"],
            "compose_hash": runtime["compose_hash"],
            "scope": "training and frozen worker roster",
        },
    }
    if scenario in {"early", "partial", "zero", "recovery"}:
        configuration["upload_gate"] = {"kind": "control"}
        configuration["allowed_clients"] = {"early": 5, "partial": 2, "zero": 0, "recovery": 2}[scenario]
    if scenario == "recovery":
        configuration["training"]["model_submission_deadline_ms"] = 90000
        configuration["faults"] = {
            "kind": "phala",
            "minimum_accepted_before_failure": 2,
            "transition_timeout": 360,
            "verify_former_authority": True,
        }
    config_file.write_text(yaml.safe_dump(configuration, sort_keys=False))
    load_config(config_file)
    render(config_file, slot, "http://127.0.0.1:9090")

    sma_file = slot / "sma.yaml"
    sma = yaml.safe_load(sma_file.read_text())
    sma["sma"].update(services={}, measurements=[])
    driver = sma["sma"]["modules"]["subprocess"]["config"]
    interpreter, _, module, *arguments = shlex.split(driver["treatment_command"])
    imports = environment["PYTHONPATH"].split(os.pathsep)
    launcher = f"import runpy, sys; sys.path[:0] = {imports!r}; runpy.run_module({module!r}, run_name='__main__')"
    driver["treatment_command"] = shlex.join([interpreter, "-c", launcher, *arguments])
    sma_file.write_text(yaml.safe_dump(sma, sort_keys=False))

    campaign_file = slot / "campaign.yaml"
    campaign = yaml.safe_load(campaign_file.read_text())
    campaign.update(campaign="vita-fl-live-" + scenario, repetitions=1, axes={})
    campaign_file.write_text(yaml.safe_dump(campaign, sort_keys=False))
    sma_command = shlex.join([
        str(ROOT / "sustainability-measurement-agent/.venv/bin/python"),
        str(ROOT / "sustainability-measurement-agent/cli/main.py"),
        "run",
        "{config}",
    ])
    command = [
        str(ROOT / "SMEW/.venv/bin/python"), "-m", "smew", "run",
        "--campaign", str(campaign_file),
        "--workdir", str(slot / "results"),
        "--command", sma_command,
        "--log-dir", str(slot / "results/supervisor-logs"),
    ]
    with (slot / "smew-console.log").open("x") as stream:
        return subprocess.run(
            command, cwd=ROOT / "SMEW", env=environment, stdout=stream, stderr=subprocess.STDOUT
        ).returncode


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=("normal", "early", "partial", "zero", "recovery"))
    parser.add_argument("--reset", action="store_true")
    arguments = parser.parse_args()
    sys.exit(run(arguments.scenario, reset=arguments.reset))
