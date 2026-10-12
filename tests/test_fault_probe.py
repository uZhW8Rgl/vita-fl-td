"""Fault execution oracles and restoration; explicit offline boundary."""

import copy
import hashlib

import httpx
import pytest

from vita_fl_td import cloud_agent_bridge as cloud
from vita_fl_td import fault_probe


def test_only_the_exact_preselected_tool_error_is_a_passing_negative_observation():
    detail = "synthetic artifact missing; not a cloud observation"
    configuration = {
        "agent_url": "https://ui.example",
        "failure_skill": cloud.STEPS[0][0],
        "expected_error_sha256": hashlib.sha256(detail.encode()).hexdigest(),
    }

    def response(request):
        messages = (
            []
            if request.url.path == "/api/sessions"
            else [
                {"role": "user", "content": configuration["failure_skill"]},
                {
                    "role": "assistant",
                    "content": "The agent could not complete this request: " + detail,
                    "events": [{"type": "error", "label": "Agent Error", "detail": detail}],
                },
            ]
        )
        return httpx.Response(200, json={"session": {"id": "a" * 12, "busy": False, "messages": messages}})

    with httpx.Client(transport=httpx.MockTransport(response)) as ui:
        assert fault_probe.observe_failure(configuration, ui=ui, auth=None, timeout=5) is False
        bad = copy.deepcopy(configuration)
        bad["expected_error_sha256"] = "ff" * 32
        with pytest.raises(ValueError, match="unrelated reason"):
            fault_probe.observe_failure(bad, ui=ui, auth=None, timeout=5)


def test_transport_failure_is_not_tool_rejection():
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(503))) as ui:
        with pytest.raises(cloud.BridgeError, match="HTTP 503"):
            fault_probe.observe_failure({"agent_url": "https://ui.example"}, ui=ui, auth=None, timeout=5)


def test_injection_failure_still_runs_restore_and_cannot_pass(tmp_path, monkeypatch):
    payload = {
        "case": "missing_artifact",
        "challenge": "a" * 64,
        "configuration": {
            "work_directory": str(tmp_path),
            "prepare_command": ["prepare"],
            "inspect_command": ["inspect"],
            "restore_command": ["restore"],
            "expected_error_sha256": "b" * 64,
            "failure_skill": cloud.STEPS[0][0],
            "expected_model": {"model_round": 2, "model": "cid"},
        },
    }
    monkeypatch.setattr(fault_probe, "accepted_state", lambda _: ("cid", "sig", "key", "publisher", 2))
    calls = []

    def adapter(command, payload, output, timeout):
        calls.append(command[0])
        if command == ["prepare"]:
            raise OSError("unrelated provider failure")
        return {
            "schema_version": 1,
            "restored": True,
            "case": payload["case"],
            "challenge": payload["challenge"],
        }

    monkeypatch.setattr(fault_probe, "run_json_command", adapter)
    with pytest.raises(OSError):
        fault_probe.execute(payload)
    assert calls == ["prepare", "restore"]
