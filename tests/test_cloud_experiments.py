
import httpx
import pytest

from vita_fl_td import cloud_experiments as cloud
from vita_fl_td.evaluation_render import render
from vita_fl_td.hardware_probe import CUSTODY_BOOLEANS


@pytest.fixture
def component_fixture(tmp_path, monkeypatch):
    policy = tmp_path / "policy.json"
    policy.write_text("{}")
    config = cloud.CloudExperimentConfig(
        "cloud-components",
        {
            "probe_url": "https://fixture.invalid/security",
            "policy_file": str(policy),
            "vita_repo": str(tmp_path),
            "token_env": "TEST_PROBE_TOKEN",
            "expected_app_id": "a" * 40,
            "image_digest": "sha256:" + "a" * 64,
        },
    )
    checks = [
        {
            "name": name,
            "actual": 1 if name == "concurrent_same_proof" else True,
            "expected": 1 if name == "concurrent_same_proof" else True,
            "passed": True,
        }
        for name in sorted(cloud.COMPONENT_CASES)
    ]
    evidence = {
        "claims": {},
        "claims_json": "{}",
        "quote": "unit-fixture",
        "event_log": [],
        "app_compose": {},
        "security_report": {
            "schema_version": 1,
            "challenge": "unit-challenge",
            "checks": checks,
            "status": "PASS",
            "storage_observations": {},
            "session_evidence_base64": "",
            "boundary": "mocked unit fixture; no cloud appraisal",
        },
    }
    monkeypatch.setenv("TEST_PROBE_TOKEN", "unit-token")
    monkeypatch.setattr(cloud.secrets, "token_hex", lambda _: "unit-challenge")
    monkeypatch.setattr(
        cloud, "appraise", lambda *a, **kw: ({key: True for key in CUSTODY_BOOLEANS}, {"verified": True})
    )
    original = httpx.Client
    monkeypatch.setattr(
        cloud.httpx,
        "Client",
        lambda **kw: original(
            transport=httpx.MockTransport(lambda request: httpx.Response(200, json=evidence)), **kw
        ),
    )
    return config, evidence, tmp_path


def test_component_checks_recompute_verdict(component_fixture):
    config, evidence, path = component_fixture
    evidence["security_report"]["checks"][0]["actual"] = False
    result = cloud.run(config, path / "result")
    assert result["status"] == "FAIL"
    assert any(not check["passed"] for check in result["checks"])


@pytest.mark.parametrize("change", ["integer_as_bool", "missing_case", "duplicate_case", "secret_field"])
def test_malformed_or_incomplete_component_reports(component_fixture, change):
    config, evidence, path = component_fixture
    checks = evidence["security_report"]["checks"]
    if change == "integer_as_bool":
        next(check for check in checks if check["name"] == "concurrent_same_proof")["actual"] = True
    elif change == "missing_case":
        checks.pop()
    elif change == "duplicate_case":
        checks.append(checks[0].copy())
    else:
        checks[0]["private_key"] = "unit-secret-must-not-be-archived"
    result = cloud.run(config, path / "result")
    assert result["status"] == ("FAIL" if change in {"missing_case", "duplicate_case"} else "ERROR")
    if change == "secret_field":
        assert not (path / "result/component-evidence.json").exists()
        assert "unit-secret" not in (path / "result/result.json").read_text()


def test_cloud_campaign_invokes_driver_and_preserves_output_contract(component_fixture):
    from dataclasses import asdict

    import yaml

    config, _, path = component_fixture
    source = path / "config.yaml"
    source.write_text(yaml.safe_dump({"schema_version": 1, **asdict(config)}))
    destination = path / "campaign"
    render("cloud", source, destination, "http://localhost:9090", repetitions=1)
    sma = yaml.safe_load((destination / "sma.yaml").read_text())["sma"]
    settings = sma["modules"]["subprocess"]["config"]
    assert "vita_fl_td.cloud_experiments" in settings["treatment_command"]
    assert settings["result_status_file"] == "result.json"
    assert settings["output_files"] == ["result.json", "junit.xml", "run-artifacts.zip"]
    assert yaml.safe_load((destination / "campaign.yaml").read_text())["repetitions"] == 1
