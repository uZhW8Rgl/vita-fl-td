"""Real SMEW -> SMA -> TD processes against loopback Control/Prometheus fixtures.

This verifies the orchestration/report contract, not a deployed FL/TEE system.
The standalone TD CI checkout skips these optional sibling-repository tests.
Run with TD installed in a Python environment containing SMA's dependencies.
"""

from __future__ import annotations

import csv
import io
import json
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml


@pytest.fixture
def stack_sources(monkeypatch):
    siblings = Path(__file__).resolve().parents[2]
    sma = siblings / "sustainability-measurement-agent"
    smew = siblings / "SMEW"
    if not (sma / "sma/sma.py").is_file() or not (smew / "smew/runner.py").is_file():
        pytest.skip("optional integration requires sibling SMA and SMEW source checkouts")
    for dependency in ("pandas", "click", "rich", "requests", "pydantic"):
        pytest.importorskip(dependency, reason="optional stack test needs SMA/SMEW runtime dependencies")
    monkeypatch.syspath_prepend(str(smew))
    return sma, smew


@pytest.fixture
def loopback_services():
    """Minimal independent wire fixtures; every unexpected endpoint fails the test."""
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zipped:
        zipped.writestr("fixture.txt", "local integration fixture, no live measurements\n")
    state = {
        "saved": {},
        "requests": [],
        "invalid_deadlines": [],
        "unexpected": [],
        "wrong_snapshot": False,
        "exports": 0,
        "prometheus_ranges": [],
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def respond(self, status, payload):
            binary = isinstance(payload, bytes)
            data = payload if binary else json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/zip" if binary else "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            request = urlsplit(self.path)
            state["requests"].append(("GET", request.path))
            if request.path == "/":
                return self.respond(200, {"prometheus": "ready"})
            if request.path == "/health":
                return self.respond(200, {"ok": True})
            if request.path == "/api/control/status":
                return self.respond(
                    200, {"runtime": {"training_phase": "setup", "contract_initialized": True}}
                )
            if request.path == "/api/training/config":
                snapshot = dict(state["saved"])
                if state["wrong_snapshot"]:
                    snapshot["model_submission_deadline_ms"] += 1
                return self.respond(200, snapshot)
            if request.path == "/api/observability/export":
                state["exports"] += 1
                return self.respond(200, archive.getvalue())
            if request.path == "/api/v1/query_range":
                query = parse_qs(request.query)
                state["prometheus_ranges"].append(query["query"][0])
                start, end = float(query["start"][0]), float(query["end"][0])
                return self.respond(
                    200,
                    {
                        "status": "success",
                        "data": {
                            "resultType": "matrix",
                            "result": [
                                {"metric": {"job": "control-api"}, "values": [[start, "1.25"], [end, "1.50"]]}
                            ],
                        },
                    },
                )
            state["unexpected"].append(("GET", request.path))
            self.respond(404, {"error": "unexpected endpoint"})

        def do_POST(self):
            path = urlsplit(self.path).path
            payload = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            state["requests"].append(("POST", path))
            if path != "/api/training/config":
                state["unexpected"].append(("POST", path))
                return self.respond(404, {"error": "unexpected endpoint"})
            if self.headers.get("Authorization") != "Bearer local-stack-fixture":
                state["unexpected"].append(("AUTH", path))
                return self.respond(401, {"error": "fixture token required"})
            deadline = payload.get("model_submission_deadline_ms")
            if type(deadline) is not int or not 1 <= deadline <= 604800000:
                state["invalid_deadlines"].append(deadline)
                return self.respond(400, {"error": "invalid deadline"})
            state["saved"].update(payload)
            self.respond(200, state["saved"])

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", state
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


@pytest.mark.parametrize("wrong_snapshot", [False, True], ids=["pass", "oracle-failure"])
def test_real_smew_sma_td_stack_preserves_verdict_and_artifacts(
    tmp_path,
    stack_sources,
    loopback_services,
    wrong_snapshot,
):
    from smew.core.report import validate_report
    from smew.runner import execute

    sma, _ = stack_sources
    base_url, services = loopback_services
    services["wrong_snapshot"] = wrong_snapshot
    training = {
        "worker_count": 4,
        "client_limit": 2,
        "rounds": 1,
        "epoch": 1,
        "model_submission_deadline_ms": 1500,
    }
    scenario = tmp_path / "scenario.yaml"
    scenario.write_text(
        yaml.safe_dump(
            {
                "scenario": "configuration",
                "control_url": base_url,
                "rpc_url": base_url + "/must-not-call-rpc",
                "training": training,
                "reset": False,
                "verify_inference": False,
                "scenario_timeout_seconds": 10,
                "poll_seconds": 0.01,
                "admin_token_env": "TD_STACK_TEST_TOKEN",
                "context": {"test_boundary": "local-orchestration-with-loopback-fixtures"},
            }
        )
    )
    generated = tmp_path / "generated"
    # Exercise production rendering too: a resolved venv symlink would silently
    # select the base interpreter and lose the TD installation in the SMA child.
    rendered = subprocess.run(
        [
            sys.executable,
            "-m",
            "vita_fl_td",
            "render",
            "--config",
            str(scenario),
            "--output",
            str(generated),
            "--prometheus",
            base_url,
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert rendered.returncode == 0, rendered.stderr
    config = yaml.safe_load((generated / "sma.yaml").read_text())
    config["sma"]["observation"].update({"max_duration": "20s", "window": {"left": 0, "right": 0}})
    config["sma"]["modules"]["subprocess"]["config"].update(
        {
            "workdir": str(tmp_path),
            "termination_grace_seconds": 0.5,
        }
    )
    # Select the actual SMA checkout; TD is installed in this same interpreter's
    # environment because SubprocessRunner intentionally strips PYTHONPATH.
    env = {
        "PYTHONPATH": str(sma),
        "TD_STACK_TEST_TOKEN": "local-stack-fixture",
        "NO_PROXY": "127.0.0.1,localhost",
        "no_proxy": "127.0.0.1,localhost",
        "LOGLEVEL": "INFO",
    }
    outcome = execute(
        config,
        workdir=tmp_path,
        command=[sys.executable, "-m", "cli.main", "run", "{config}", "--probe", "none"],
        config_path=tmp_path / "resolved-sma.yaml",
        log_path=tmp_path / "smew.log",
        env=env,
        timeout=30,
        grace_period=1,
        poll_interval=0.02,
    )
    assert outcome.report_dir is not None, outcome.log_tail
    report = Path(outcome.report_dir)
    run = json.loads((report / "run.json").read_text())
    result = json.loads((report / "subprocess_output/result.json").read_text())
    junit = ET.parse(report / "subprocess_output/junit.xml").getroot()
    validation = validate_report(report, config)
    verdict = "FAIL" if wrong_snapshot else "PASS"
    assert result["schema_version"] == 1
    assert result["status"] == verdict
    assert result["scenario"] == "configuration"
    assert result["context"]["test_boundary"] == "local-orchestration-with-loopback-fixtures"
    assert junit.attrib["tests"] == "1"
    assert junit.attrib["failures"] == str(int(wrong_snapshot))
    assert junit.attrib["errors"] == "0"
    assert run["status"] == ("error" if wrong_snapshot else "ok")
    assert run["user_data"]["subprocess_exit_code"] == int(wrong_snapshot)
    assert validation.ok is not wrong_snapshot, validation.errors
    assert validation.summary["result_status"] == verdict
    assert outcome.exit_code == int(wrong_snapshot), outcome.log_tail
    assert outcome.state == ("failed" if wrong_snapshot else "succeeded"), outcome.log_tail
    if wrong_snapshot:
        failed = [check for check in result["checks"] if not check["passed"]]
        assert failed == [
            {"name": "saved_model_submission_deadline_ms", "actual": 1501, "expected": 1500, "passed": False}
        ]
        assert any("only PASS succeeds" in error for error in validation.errors)
        assert junit.find("testcase/failure") is not None
    else:
        assert outcome.validation is not None and outcome.validation.ok
        assert services["invalid_deadlines"] == [0, -1, True, 604800001]
        assert len(result["checks"]) == len(training) + 4
        assert all(check["passed"] for check in result["checks"])
    assert services["saved"] == training
    assert services["unexpected"] == []
    assert services["exports"] == 1
    assert len(services["prometheus_ranges"]) == 3
    assert all(
        path not in {"/api/training/start", "/api/training/reset", "/must-not-call-rpc"}
        for _, path in services["requests"]
    )
    manifest = json.loads((report / "manifest.json").read_text())
    assert len(manifest["data_files"]) == 3
    for metadata in manifest["data_files"].values():
        assert metadata["rows"] == 2
        with (report / "data" / metadata["filename"]).open() as stream:
            assert len(list(csv.DictReader(stream))) == 2
    assert (report / "subprocess_logs/treatment.stdout.log").is_file()
    assert (report / "subprocess_logs/treatment.stderr.log").is_file()
    sidecar = json.loads((report / "smew.json").read_text())
    assert sidecar["state"] == outcome.state
    with zipfile.ZipFile(report / "subprocess_output/run-artifacts.zip") as archive:
        assert json.loads(archive.read("result.json"))["status"] == verdict
        assert {"junit.xml", "configuration.json", "observability.zip"} <= set(archive.namelist())
        with zipfile.ZipFile(io.BytesIO(archive.read("observability.zip"))) as observability:
            assert observability.read("fixture.txt").startswith(b"local integration fixture")
