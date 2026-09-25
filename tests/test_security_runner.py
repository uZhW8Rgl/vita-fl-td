"""The system runner refuses incomplete or falsely green external probe reports."""

import json
import sys
from pathlib import Path

import pytest

from vita_fl_td.config import Config
from vita_fl_td.results import CheckFailed
from vita_fl_td.runner import Runner
from vita_fl_td.security_bridge import REQUIRED_CHECKS


class Chain:
    def finalized(self):
        return {"model_round": 6, "model": "final-cid"}


def report():
    return {
        "ok": True,
        "status": "PASS",
        "execution_mode": "cloud-agent-security",
        "stage": "security-probes-completed",
        "checks": [{"name": name, "passed": True, "status": "PASS"} for name in REQUIRED_CHECKS],
        "coverage_gaps": [{"threat": "T13", "status": "SKIP"}],
        "agent_session_id": "session-fixture",
        "inference": {
            "ok": True,
            "stage": "verified-and-transparency-logged",
            "agent_url": "https://ui.test",
            "verification": {"model_version": "round-6", "dcap_collateral_verified": True},
            "model_provenance": {
                "model_cid": "final-cid",
                "round": 6,
                "chain_id": 31337,
                "gm_storage": "0x" + "11" * 20,
            },
        },
    }


def runner(tmp_path, monkeypatch, result):
    config = Config(
        scenario="security",
        gm_storage_address="0x" + "11" * 20,
        security={"command": [sys.executable]},
        inference={
            "mode": "cloud-agent",
            "command": [sys.executable],
            "expected_image_digest": "sha256:" + "a" * 64,
        },
    )
    value = Runner(config, tmp_path, control=object(), chain=Chain())
    value.chain_identity = {"chain_id": 31337, "gm_storage": config.gm_storage_address}
    monkeypatch.setattr("vita_fl_td.runner.run_json_command", lambda *args, **kwargs: result)
    return value


def test_external_probes_preserve_gap_and_positive_inference_artifact(tmp_path, monkeypatch):
    value = runner(tmp_path, monkeypatch, report())
    value.security()
    assert value.results.data["security_coverage_gaps"][0]["status"] == "SKIP"
    assert value.results.data["agent"]["session_id"] == "session-fixture"
    assert (
        json.loads((Path(tmp_path) / "inference.json").read_text())["verification"]["model_version"]
        == "round-6"
    )


@pytest.mark.parametrize("bad", ["missing", "failed", "old-model", "no-dcap", "wrong-contract"])
def test_incomplete_or_wrong_external_security_evidence_fails(tmp_path, monkeypatch, bad):
    result = report()
    if bad == "missing":
        result["checks"].pop()
    elif bad == "failed":
        result["checks"][0]["passed"] = False
    elif bad == "old-model":
        result["inference"]["model_provenance"]["model_cid"] = "old-cid"
    elif bad == "no-dcap":
        result["inference"]["verification"]["dcap_collateral_verified"] = False
    else:
        result["inference"]["model_provenance"]["gm_storage"] = "0x" + "22" * 20
    value = runner(tmp_path, monkeypatch, result)
    with pytest.raises(CheckFailed):
        value.security()


def test_unavailable_security_probe_is_an_error_with_retained_partial_checks(tmp_path, monkeypatch):
    result = report()
    result.update(status="ERROR", ok=False, checks=result["checks"][:1], error={"stage": "security-rpc"})
    value = runner(tmp_path, monkeypatch, result)
    with pytest.raises(RuntimeError, match="security-rpc"):
        value.security()
    assert value.results.data["security_checks"] == result["checks"]
