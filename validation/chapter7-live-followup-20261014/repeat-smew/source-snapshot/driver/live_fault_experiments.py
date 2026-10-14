"""Actual service faults in measured test images, through the normal live agent.

Storage faults alter real IPFS HTTP responses; recording/appraisal faults break
actual dependency connections. Receipt suppression changes the live response.
Confirmed injection, specified errors, unchanged accepted state and successful
restoration are required. No production verifier is mocked.
"""

from __future__ import annotations

import argparse
import hashlib
import secrets
import shutil
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import yaml

from . import cloud_agent_bridge as cloud
from .fault_probe import accepted_state
from .native_receiver_control import command
from .results import CheckFailed, Results

CASES = {
    "missing_artifact": ("fetch_latest_verified_tee_model_bundle", "HTTP Error 404: Not Found"),
    "substituted_artifact": ("fetch_latest_verified_tee_model_bundle", "Expecting value: line 1 column 1"),
    "wrong_key_round": (
        "fetch_latest_verified_tee_model_bundle",
        "Encrypted global model key-bundle round does not match the finalized on-chain round.",
    ),
    "log_unavailable": ("fetch_latest_verified_tee_model_bundle", "receiver response lacks X-Sello-Receipt"),
    "appraisal_unavailable": (
        "fetch_latest_verified_tee_model_bundle",
        "Phala quote verification is unavailable",
    ),
    "missing_receipt": ("generate_random_tee_chestmnist_image", "receiver response lacks X-Sello-Receipt"),
    "changed_inference_response": (
        "run_and_verify_tee_inference",
        "receipt output hash does not match the exact response",
    ),
}


@dataclass
class Config:
    scenario: str
    target: dict
    context: dict = field(default_factory=dict)
    timeout_seconds: float = 7200


def load(path):
    value = yaml.safe_load(Path(path).read_text())
    if value.pop("schema_version", None) != 1:
        raise ValueError("Schema 1 required")
    config = Config(**value)
    if config.scenario != "live-fault-integrity" or config.target.get("cases") != list(CASES):
        raise ValueError("Complete live fault matrix required")
    return config


def network(client, target, mode, challenge):
    reply = client.post(
        target["agent_url"] + "/api/sessions/evaluation-network/" + mode,
        auth=cloud._credentials(target["agent_url"]),
        json={"challenge": challenge},
    )
    reply.raise_for_status()
    value = reply.json()
    if value.get("case") != mode or value.get("challenge") != challenge:
        raise ValueError("Network control binding mismatch")
    if mode != "none" and value.get("resolved_only_loopback") is not True:
        raise ValueError("Actual DNS fault unconfirmed")
    return value


def positive(result, target, name):
    report = cloud.run(
        {
            "index": None,
            "manipulation": False,
            "timeout_seconds": 600,
            "expected_system": target["expected_system"],
            "expected_model": target["expected_model"],
            "expected_image_digest": target["image_digest"],
            "rpc_url": target["rpc_url"],
            "output_directory": str(result.directory / name),
        },
        agent_url=target["agent_url"],
        scitt_url=target["scitt_url"],
        audit_policy=target["audit_policy"],
        vita_repo=target["vita_repo"],
        scitt_development=True,
    )
    result.check(name + ":full_verified_inference", report.get("ok"), True)
    result.observe(
        name,
        {
            "agent_session_id": report["agent_session_id"],
            "model_provenance": report["model_provenance"],
            "receiver_identity": report["receiver_identity"],
            "total_seconds": report["total_seconds"],
        },
    )


def failure(result, target, name, client):
    skill, needle = CASES[name]
    requests = cloud._Requests(600)
    auth = cloud._credentials(target["agent_url"])
    session = cloud._session(
        requests.read(
            client, "POST", target["agent_url"] + "/api/sessions", "fault-session", auth=auth, payload={}
        ),
        "fault-session",
    )
    previous = session["messages"]
    for action, stage in cloud.STEPS:
        session = cloud._session(
            requests.read(
                client,
                "POST",
                target["agent_url"] + "/api/chat",
                action,
                auth=auth,
                payload={"session_id": session["id"], "message": action},
            ),
            action,
            session["id"],
        )
        if action != skill:
            cloud._tool(session, previous, action, stage)
            previous = session["messages"]
            continue
        messages = session["messages"]
        assistant = messages[-1]
        events = assistant.get("events", [])
        result.check(name + ":history_preserved", messages[:-2] == previous, True)
        result.check(
            name + ":explicit_failure",
            len(events) == 1 and events[0].get("type") == "error" and events[0].get("label") == "Agent Error",
            True,
        )
        detail = events[0]["detail"]
        result.check(name + ":source_guard", needle in detail, True)
        result.check(
            name + ":not_displayed_verified",
            assistant.get("content") == "The agent could not complete this request: " + detail,
            True,
        )
        result.observe(
            name + ":error",
            {
                "agent_session_id": session["id"],
                "failure_skill": skill,
                "error_detail_sha256": hashlib.sha256(detail.encode()).hexdigest(),
                "required_error_fragment": needle,
            },
        )
        return
    raise ValueError("Declared failure stage not reached")


def run(config, directory):
    result = Results(Path(directory), config)
    target = config.target
    failures = []
    errors = []
    result.data["boundary"] = (
        "live agent/native receiver, dedicated measured fault images, real dependency connections and IPFS responses"
    )
    with httpx.Client(timeout=180, trust_env=False, follow_redirects=False) as client:
        try:
            before = accepted_state(target)
            result.check("selected_model", before[0], target["expected_model"]["model"])
            result.check("selected_round", before[4], target["expected_model"]["model_round"])
            positive(result, target, "positive_control")
            for name in CASES:
                challenge = secrets.token_hex(32)
                try:
                    if name == "appraisal_unavailable":
                        active = network(client, target, name, challenge)
                        result.write(name + "-injection.json", active)
                        result.check(name + ":actual_dns_fault", active["resolved_only_loopback"], True)
                    else:
                        active = command(target, name, challenge=challenge)
                        result.write(name + "-injection.json", active)
                        result.check(name + ":measured_injection", active["claims"]["mode"], name)
                        if name == "log_unavailable":
                            result.check(
                                name + ":actual_log_dns_fault", active["claims"]["log_dns_blocked"], True
                            )
                    failure(result, target, name, client)
                    if name != "appraisal_unavailable":
                        after = command(target, "state")
                        result.write(name + "-observation.json", after)
                        result.check(name + ":actual_fault_effect", after["claims"]["fault_hits"] > 0, True)
                    result.check(
                        name + ":accepted_publication_preserved", accepted_state(target) == before, True
                    )
                except CheckFailed:
                    failures.append(name)
                except Exception as error:
                    errors.append(name)
                    result.observe(name + ":technical_error", {"type": type(error).__name__})
                finally:
                    reset_network = network(client, target, "none", secrets.token_hex(32))
                    restored = command(target, "none")
                    result.write(name + "-restoration.json", restored)
                    result.check(name + ":receiver_restored", restored["claims"]["mode"], "none")
                    result.check(name + ":agent_restored", reset_network["mode"], "none")
                positive(result, target, name + "-restored-control")
            positive(result, target, "restored_control")
            result.data["status"] = "ERROR" if errors else "FAIL" if failures else "PASS"
            result.data["failed_conditions"] = failures
            result.data["technical_error_conditions"] = errors
        except CheckFailed:
            result.data["status"] = "FAIL"
            result.data["errors"].append("Positive/restoration oracle failed")
        except Exception as error:
            result.data["status"] = "ERROR"
            result.data["errors"].append("Fault execution/restoration unavailable: " + type(error).__name__)
        finally:
            try:
                network(client, target, "none", secrets.token_hex(32))
                command(target, "none")
            except Exception:
                result.data["status"] = "ERROR"
                result.data["errors"].append("Final neutralization unavailable")
            result.save()
    return result.data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("results") / secrets.token_hex(16))
    parser.add_argument("--publish-artifacts", type=Path)
    args = parser.parse_args(argv)
    report = run(load(args.config), args.output)
    if args.publish_artifacts:
        args.publish_artifacts.mkdir(parents=True, exist_ok=True)
        for name in ["result.json", "junit.xml"]:
            shutil.copyfile(args.output / name, args.publish_artifacts / name)
        with zipfile.ZipFile(
            args.publish_artifacts / "run-artifacts.zip", "w", zipfile.ZIP_DEFLATED
        ) as archive:
            for path in args.output.rglob("*"):
                if path.is_file() and ".private." not in path.name:
                    archive.write(path, path.relative_to(args.output))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
