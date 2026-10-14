"""Experiment oracle/privacy regression; crypto fixtures have synthetic DCAP.

These local tests do not contribute to the Chapter 7 cloud assertion totals.
"""

import json
from dataclasses import asdict

import httpx
import pytest
import yaml
from test_archive_replay import exported  # noqa: F401
from test_transparency_air_audit import VITA_REPO, fixture, sut_air_bundle  # noqa: F401

from vita_fl_td import evidence_experiments as experiments
from vita_fl_td.evaluation_render import render
from vita_fl_td.results import CheckFailed, Results
from vita_fl_td.score_history import read_call
from vita_fl_td.training_audit import TrainingAuditError


def training_config(tmp_path):
    return experiments.EvidenceConfig(
        "training-mutations",
        {
            "policy_file": str(tmp_path / "policy.json"),
            "history_file": str(tmp_path / "history.json"),
            "artifact_directory": str(tmp_path),
            "expected_rounds": [0, 1],
        },
    )


@pytest.mark.parametrize("actual", [None, "WRONG_HISTORY_DOMAIN", "CONTRIBUTION_SIGNATURE_MISMATCH"])
def test_negative_case_requires_the_exact_rejection(tmp_path, actual):
    result = Results(tmp_path / "results", training_config(tmp_path))

    def verify():
        if actual:
            raise TrainingAuditError(actual)

    if actual == "CONTRIBUTION_SIGNATURE_MISMATCH":
        experiments.expect_rejection(result, "signature", verify, actual, boundary="test")
    else:
        with pytest.raises(CheckFailed):
            experiments.expect_rejection(
                result, "signature", verify, "CONTRIBUTION_SIGNATURE_MISMATCH", boundary="test"
            )


def test_unexpected_failure_is_error_without_private_exception_text(tmp_path, monkeypatch):
    cfg = training_config(tmp_path)
    for name in ("policy.json", "history.json"):
        (tmp_path / name).write_text("{}")

    def broken(*args):
        raise OSError("secret-owner-token-must-not-be-published")

    monkeypatch.setattr(experiments, "training", broken)
    result = experiments.execute(cfg, tmp_path / "result")
    assert result["status"] == "ERROR"
    assert "secret-owner-token" not in json.dumps(result)
    assert result["checks"] == []


def test_inner_crypto_and_owner_io_campaign_with_synthetic_dcap_fixture(exported, tmp_path):  # noqa: F811
    archive, policy, owner, files, _ = exported
    cfg = experiments.EvidenceConfig(
        "inference-mutations",
        {
            "policy_file": str(policy),
            "archive_file": str(archive),
            "vita_repo": str(VITA_REPO),
            "owner": True,
        },
    )
    original = archive.read_bytes()
    result = experiments.execute(cfg, tmp_path / "result")
    assert result["status"] == "PASS", result
    assert len(result["checks"]) == 31
    assert archive.read_bytes() == original
    report_text = "\n".join(p.read_text() for p in (tmp_path / "result").glob("*.json*"))
    assert owner.hpke_private_key.hex() not in report_text
    assert "authorization_token" not in report_text
    assert "test-job" not in report_text
    names = {c["name"] for c in result["checks"]}
    assert {
        "scitt_inclusion_signature",
        "scitt_publisher_signature",
        "sello_receiver_signature",
        "owner_exact_input",
        "owner_exact_output",
    } <= names


@pytest.mark.parametrize(
    "body",
    [
        {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "network failed"}},
        {"jsonrpc": "2.0", "id": 2, "result": "0x"},
        {"jsonrpc": "2.0", "id": 1, "error": {"data": "0xdeadbeef"}},
    ],
)
def test_rpc_or_unknown_errors_cannot_be_counted_as_contract_rejections(body):
    from types import SimpleNamespace

    from vita_fl_td.clients import Budget

    with httpx.Client(
        base_url="http://fixture.invalid",
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json=body)),
    ) as client:
        chain = SimpleNamespace(sequence=0, http=client, budget=Budget(30))
        with pytest.raises(ValueError):
            read_call(chain, "0x" + "a" * 40, "0x" + "b" * 40, "0x", "0x1")


def test_evidence_campaign_has_deadline_artifact_and_status_contract(tmp_path):
    cfg = training_config(tmp_path)
    for filename in ("policy.json", "history.json"):
        (tmp_path / filename).write_text("{}")
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump({"schema_version": 1, **asdict(cfg)}))
    render("evidence", path, tmp_path / "campaign", "http://localhost:9090", repetitions=1)
    sma = yaml.safe_load((tmp_path / "campaign/sma.yaml").read_text())["sma"]
    subprocess_config = sma["modules"]["subprocess"]["config"]
    assert "vita_fl_td.evidence_experiments" in subprocess_config["treatment_command"]
    assert subprocess_config["result_status_file"] == "result.json"
    assert subprocess_config["output_files"] == ["result.json", "junit.xml", "run-artifacts.zip"]
    assert sma["observation"]["max_duration"] == "2100s"


def test_cross_session_campaign_rejects_valid_foreign_sessions_with_synthetic_dcap(exported, tmp_path):  # noqa: F811
    archive, policy, _owner, _files, _ = exported
    cfg = experiments.EvidenceConfig(
        "inference-mutations",
        {"policy_file": str(policy), "archive_file": str(archive),
         "vita_repo": str(VITA_REPO), "owner": True, "cross_session_substitution": True},
    )
    result = experiments.execute(cfg, tmp_path / "cross-session-result")
    assert result["status"] == "PASS", result
    assert len(result["checks"]) == 36
    controls = [c for c in result["checks"] if c["name"].startswith("foreign_session_control:")]
    rejections = [c for c in result["checks"] if c["name"].startswith("genuine_foreign_session:")]
    assert len(controls) == len(rejections) == 2
    assert all(c["passed"] for c in controls + rejections)
    mutations = [v["value"] for v in map(json.loads, (tmp_path / "cross-session-result/observations.jsonl").read_text().splitlines())
                 if v["kind"] == "foreign-session-provenance"]
    assert len({m["session_statement_payload_sha256"] for m in mutations}) == 2
    assert all(m["session_statement_payload_sha256"] != m["original_air_session_sha256"] for m in mutations)
