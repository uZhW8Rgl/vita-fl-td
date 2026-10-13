import json
import subprocess
import sys
import zipfile

import pytest
import yaml

from vita_fl_td.cli import main, publish, render, summarize
from vita_fl_td.config import Config, Training, load_config
from vita_fl_td.results import Results


def write_config(tmp_path, **overrides):
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump({"scenario": "configuration", "verify_inference": False, **overrides}))
    return path


def test_standard_roster_and_threshold_are_six_and_five(tmp_path):
    config = load_config(write_config(tmp_path))
    assert config.training.worker_count == 6
    assert config.training.client_limit == 5


@pytest.mark.parametrize(
    "training",
    [
        {"client_limit": 6},
        {"client_limit": 0},
        {"worker_count": True},
        {"model_submission_deadline_ms": 604800001},
    ],
)
def test_invalid_configuration_fails_before_any_http_call(tmp_path, training):
    with pytest.raises(ValueError):
        load_config(write_config(tmp_path, training=training))


def test_plan_is_offline_and_accepts_sma_parameter_spelling(tmp_path, capsys):
    path = write_config(tmp_path, control_url="http://unreachable.invalid")
    assert (
        main(["plan", "--config", str(path), "--client_limit=5", "--model_submission_deadline_ms=90000"]) == 0
    )
    plan = json.loads(capsys.readouterr().out)
    assert plan["training"]["model_submission_deadline_ms"] == 90000


def test_render_reuses_virtualenv_interpreter_and_declares_outputs(tmp_path):
    path = write_config(tmp_path)
    render(path, tmp_path / "generated", "http://127.0.0.1:9090")
    generated = yaml.safe_load((tmp_path / "generated/sma.yaml").read_text())["sma"]
    runner = generated["modules"]["subprocess"]["config"]
    assert sys.executable in runner["treatment_command"]
    assert runner["result_status_file"] in runner["output_files"]
    assert runner["treatment_parameters"]["client_limit"] == 5
    assert "namespace=" not in str(generated["measurements"])


def test_repeated_sma_invocations_use_fresh_results_and_replace_stale_pass(tmp_path):
    published = tmp_path / "published"
    published.mkdir()
    (published / "result.json").write_text('{"status":"PASS"}')
    bad = write_config(tmp_path, training={"client_limit": 99})
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "vita_fl_td",
            "run",
            "--config",
            str(bad),
            "--publish-artifacts",
            str(published),
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 2
    assert json.loads((published / "result.json").read_text())["status"] == "ERROR"
    assert (published / "junit.xml").is_file()
    assert zipfile.is_zipfile(published / "run-artifacts.zip")


def test_reporting_does_not_drop_failed_or_timed_out_attempts(tmp_path):
    for status, duration in [("PASS", 10), ("PASS", 30), ("FAIL", 50), ("TIMEOUT", 100)]:
        directory = tmp_path / str(duration)
        result = Results(directory, Config())
        result.data.update(status=status, elapsed_seconds=duration)
        result.write("result.json", result.data)
    output = tmp_path / "summary.csv"
    assert summarize(tmp_path, output) == 4
    import csv

    row = next(csv.DictReader(output.open()))
    assert row["attempts"] == "4"
    assert row["success_rate"] == "0.5"
    assert row["median_success_seconds"] == "20.0"
    assert row["timeouts"] == "1"


def test_result_archive_excludes_diagnostic_logs_and_secrets(tmp_path):
    source, target = tmp_path / "run", tmp_path / "published"
    result = Results(source, Config())
    (source / "inference.stderr.log").write_text("SECRET DIAGNOSTICS")
    (source / "cloud-agent.json").write_text('{"agent_session_id": "test-session"}')
    (source / "cloud-agent-steps.jsonl").write_text('{"stage": "model-fetch", "status": "passed"}\n')
    for stage in ("before", "after"):
        (source / f"failed-round-inputs-{stage}.json").write_text('{"policy": {"accepted": 2}}')
    result.save()
    publish(source, target)
    with zipfile.ZipFile(target / "run-artifacts.zip") as archive:
        assert "result.json" in archive.namelist()
        assert "inference.stderr.log" not in archive.namelist()
        assert "cloud-agent.json" in archive.namelist()
        assert "cloud-agent-steps.jsonl" in archive.namelist()
        assert "failed-round-inputs-before.json" in archive.namelist()
        assert "failed-round-inputs-after.json" in archive.namelist()


def test_result_directory_cannot_silently_overwrite_a_previous_attempt(tmp_path):
    Results(tmp_path / "run", Config())
    with pytest.raises(ValueError, match="already contains"):
        Results(tmp_path / "run", Config())


@pytest.mark.parametrize("scenario", ["partial", "early", "zero"])
def test_scenarios_cannot_claim_controlled_uploads_without_a_gate(scenario):
    allowed = {"partial": 2, "early": 5, "zero": 0}[scenario]
    with pytest.raises(ValueError, match="upload gate"):
        Config(scenario=scenario, allowed_clients=allowed).validate()


def test_summary_keeps_deadlines_and_deployments_separate(tmp_path):
    import csv

    for number, deadline, commit in [(1, 45000, "a"), (2, 90000, "a"), (3, 45000, "b")]:
        config = Config(training=Training(model_submission_deadline_ms=deadline), context={"commit": commit})
        result = Results(tmp_path / str(number), config)
        result.data["status"] = "PASS"
        result.save()
    # A transferred duplicate is the same attempt, not an extra repetition.
    publish(tmp_path / "1", tmp_path / "published")
    output = tmp_path / "summary.csv"
    assert summarize(tmp_path, output) == 3
    with output.open() as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 3
    assert all(row["attempts"] == "1" for row in rows)
    assert len({row["condition_id"] for row in rows}) == 3
    assert {row["model_submission_deadline_ms"] for row in rows} == {"45000", "90000"}


@pytest.mark.parametrize("contents", ["{broken", '{"schema_version":1}', "[]"])
def test_summary_does_not_silently_omit_damaged_reports(tmp_path, contents):
    Results(tmp_path / "valid", Config()).save()
    (tmp_path / "result.json").write_text(contents)
    with pytest.raises(ValueError, match="Cannot summarize"):
        summarize(tmp_path, tmp_path / "summary.csv")
    assert not (tmp_path / "summary.csv").exists()


def test_summary_rejects_conflicting_copies_of_an_attempt(tmp_path):
    result = Results(tmp_path / "original", Config())
    result.save()
    duplicate = tmp_path / "duplicate"
    duplicate.mkdir()
    record = dict(result.data, status="PASS")
    (duplicate / "result.json").write_text(json.dumps(record))
    with pytest.raises(ValueError, match="conflicting"):
        summarize(tmp_path, tmp_path / "summary.csv")


def test_summary_with_no_attempts_has_a_clear_cli_error(tmp_path, capsys):
    assert main(["summarize", str(tmp_path)]) == 2
    assert "No result.json" in capsys.readouterr().err


def test_recover_still_releases_upload_gate_when_worker_restore_fails(tmp_path, monkeypatch):
    from vita_fl_td import faults
    from vita_fl_td.cli import recover

    restored = []
    (tmp_path / "worker-fault.json").write_text('{"target":"worker"}')
    (tmp_path / "upload-gate.json").write_text('{"context":{"run_id":"test"}}')

    class Gate:
        def __init__(self, *args, **kwargs):
            assert kwargs["context"] == {"run_id": "test"}

        def cleanup(self):
            restored.append("gate")

    monkeypatch.setattr(faults, "CommandUploadGate", Gate)
    config = Config(upload_gate={"gate_argv": ["arm"], "release_argv": ["release"]})
    with pytest.raises(RuntimeError, match="worker restoration"):
        recover(config, tmp_path)
    assert restored == ["gate"]


def test_detail_tables_preserve_timeout_trials_and_expected_mutation_decisions(tmp_path):
    import csv

    normal = Results(tmp_path / "normal", Config())
    normal.data["status"] = "PASS"
    normal.save()
    for status in ("PASS", "TIMEOUT"):
        recovery = Results(tmp_path / status, Config(scenario="recovery"))
        recovery.data["status"] = status
        recovery.data["timings_seconds"] = {"aggregator_reselection": 3}
        if status == "PASS":
            recovery.data["timings_seconds"]["recovery_publication"] = 20
        recovery.save()
    manipulation = Results(tmp_path / "manipulation", Config(scenario="manipulation"))
    manipulation.data.update(
        status="FAIL",
        mutation_checks=[
            {
                "name": "changed_response",
                "expected": "RESPONSE_HASH_MISMATCH",
                "actual": "accept",
                "passed": False,
                "elapsed_seconds": 0.1,
            }
        ],
    )
    manipulation.save()
    output = tmp_path / "summary.csv"
    assert summarize(tmp_path, output) == 4

    def rows(name):
        with (tmp_path / f"summary.{name}.csv").open() as stream:
            return list(csv.DictReader(stream))

    recovery_rows = rows("recovery")
    assert {r["status"] for r in recovery_rows} == {"PASS", "TIMEOUT"}
    assert all(json.loads(r["baseline_run_ids"]) == [normal.data["run_id"]] for r in recovery_rows)
    assert next(r for r in recovery_rows if r["status"] == "TIMEOUT")["recovery_publication_seconds"] == ""
    failed_mutation = rows("manipulations")[0]
    assert failed_mutation["actual"] == "accept"
    assert failed_mutation["expected"] == "RESPONSE_HASH_MISMATCH"
    assert failed_mutation["passed"] == "False"
    duration = next(row for row in rows("timings") if row["metric"] == "recovery_publication")
    assert duration["attempts"] == "2"
    assert duration["measured_successes"] == "1"
    assert duration["median_success_seconds"] == "20"
