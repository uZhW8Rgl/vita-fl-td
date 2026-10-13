"""Observe controlled failures through the normal, authenticated cloud agent.

An injection must be independently confirmed, its expected tool error pinned
before the run, and the last accepted model unchanged. Transport outages and
unknown exceptions are ERROR. Provider/storage preparation uses explicit argv
adapters; no mutable fault interface is added to an approved worker.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import httpx

from . import cloud_agent_bridge as cloud
from .clients import Budget, Chain
from .process import run_json_command


def accepted_state(configuration):
    chain = Chain(
        SimpleNamespace(rpc_url=configuration["rpc_url"], gm_storage_address=configuration["gm_storage"]),
        Budget(60),
    )
    try:
        system = chain.connect()
        if (
            system["chain_id"] != configuration["expected_system"]["chain_id"]
            or system["device_registry"].lower()
            != configuration["expected_system"]["device_registry"].lower()
        ):
            raise ValueError("fault target differs from the selected ledger domain")
        block = chain.rpc("eth_blockNumber", [])
        return chain.call(
            chain.gm,
            "getFinalizedModelBundle()",
            ["string", "string", "string", "address", "uint256", "bytes"],
            block=block,
        )
    finally:
        chain.close()


def observe_failure(configuration, *, ui, auth, timeout):
    url = cloud.origin(configuration["agent_url"])
    requests = cloud._Requests(timeout)
    session = cloud._session(
        requests.read(ui, "POST", url + "/api/sessions", "fault-session", auth=auth, payload={}),
        "fault-session",
    )
    previous = session["messages"]
    for skill, expected_stage in cloud.STEPS:
        session = cloud._session(
            requests.read(
                ui,
                "POST",
                url + "/api/chat",
                skill,
                auth=auth,
                payload={"session_id": session["id"], "message": skill},
            ),
            skill,
            session["id"],
        )
        if skill != configuration["failure_skill"]:
            cloud._tool(session, previous, skill, expected_stage)
            previous = session["messages"]
            continue
        messages = session["messages"]
        if (
            len(messages) != len(previous) + 2
            or messages[:-2] != previous
            or messages[-2] != {"role": "user", "content": skill}
        ):
            raise ValueError("fault attempt has a different history")
        assistant = messages[-1]
        events = assistant.get("events")
        if (
            not isinstance(events, list)
            or len(events) != 1
            or events[0].get("type") != "error"
            or events[0].get("label") != "Agent Error"
            or not isinstance(events[0].get("detail"), str)
        ):
            raise ValueError("expected explicit tool failure missing")
        if hashlib.sha256(events[0]["detail"].encode()).hexdigest() != configuration["expected_error_sha256"]:
            raise ValueError("tool failed for an unrelated reason")
        if assistant.get("content") != "The agent could not complete this request: " + events[0]["detail"]:
            raise ValueError("tool error is not shown as an error")
        return False
    raise ValueError("configured failure tool was not reached")


def execute(payload):
    config, name = payload["configuration"], payload["case"]
    negative = name not in {"positive_control", "restored_control"}
    timeout = config.get("timeout_seconds", 600)
    directory = Path(config["work_directory"])
    directory.mkdir(parents=True, exist_ok=True)
    if negative:
        if not all(config.get(k) for k in ("prepare_command", "inspect_command", "restore_command")):
            raise ValueError("confirmed injection and independent restoration required")
        if config.get("failure_skill") not in {s for s, _ in cloud.STEPS} or not re.fullmatch(
            r"[a-f0-9]{64}", config.get("expected_error_sha256", "")
        ):
            raise ValueError("preselected tool and exact error fingerprint required")
    before = accepted_state(config)
    if before[4] != config["expected_model"]["model_round"] or before[0] != config["expected_model"]["model"]:
        raise ValueError("last accepted model differs from the selected control")
    try:
        if negative:
            prepared = run_json_command(
                config["prepare_command"], payload, directory / "prepare.private.json", timeout
            )
            expected = {"schema_version": 1, "ready": True, "case": name, "challenge": payload["challenge"]}
            if prepared != expected:
                raise ValueError("fault preparation unconfirmed")
            inspected = run_json_command(
                config["inspect_command"], payload, directory / "inspect.private.json", timeout
            )
            if inspected != {
                "schema_version": 1,
                "fault_active": True,
                "case": name,
                "challenge": payload["challenge"],
            }:
                raise ValueError("actual fault unconfirmed")
            auth = cloud._credentials(cloud.origin(config["agent_url"]))
            with httpx.Client(verify=True, trust_env=False, follow_redirects=False) as ui:
                verified = observe_failure(config, ui=ui, auth=auth, timeout=timeout)
        else:
            report = cloud.run(
                {
                    "index": None,
                    "manipulation": False,
                    "timeout_seconds": timeout,
                    "expected_system": config["expected_system"],
                    "expected_model": config["expected_model"],
                    "expected_image_digest": config["expected_image_digest"],
                    "rpc_url": config["rpc_url"],
                    "output_directory": str(directory),
                },
                agent_url=config["agent_url"],
                scitt_url=config["scitt_url"],
                audit_policy=config["audit_policy"],
                vita_repo=config["vita_repo"],
                scitt_development=config.get("scitt_development", False),
            )
            if report.get("ok") is not True:
                raise ValueError("positive control did not verify")
            verified = True
        after = accepted_state(config)
        return {
            "schema_version": 1,
            "execution_mode": "deployed-probe",
            "case": name,
            "challenge": payload["challenge"],
            "code": "FAIL_CLOSED" if negative else "VERIFIED",
            "facts": {
                "verified_result": verified,
                "fault_confirmed": negative,
                "accepted_state_preserved": before == after,
            },
        }
    finally:
        if negative:
            restored = run_json_command(
                config["restore_command"], payload, directory / "restore.private.json", timeout
            )
            if restored != {
                "schema_version": 1,
                "restored": True,
                "case": name,
                "challenge": payload["challenge"],
            }:
                raise RuntimeError("fault restoration unconfirmed")


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    print(json.dumps(execute(json.load(sys.stdin))))


if __name__ == "__main__":
    main()
