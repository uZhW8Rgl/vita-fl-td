"""Real local workload/report execution; no fake cloud status."""

import json
import shlex
import sys
from pathlib import Path

import pytest
import yaml

from vita_fl_td.component_suite import ComponentConfig, junit_counts, run
from vita_fl_td.evaluation_render import render


def config():
    siblings = Path(__file__).resolve().parents[2]
    if not (siblings / "vita-fl/agent").is_dir():
        pytest.skip("optional component runner needs the adjacent VITA checkout")
    return ComponentConfig(
        str(siblings / "vita-fl"),
        str(siblings / "vita-fl-td"),
        python=sys.executable,
        groups=["history-audit"],
    )


def test_component_workload_executes_real_tests_and_preserves_local_boundary(tmp_path):
    result = run(config(), tmp_path / "results")
    assert result["status"] == "PASS"
    assert result["boundary"].startswith("local-component")
    observations = [
        json.loads(line) for line in (tmp_path / "results/observations.jsonl").read_text().splitlines()
    ]
    assert observations[0]["value"]["tests"] >= 20
    assert observations[0]["value"]["failures"] == 0


def test_missing_toolchain_is_error_and_cannot_reuse_previous_pass(tmp_path):
    c = config()
    c.python = "/missing-python-component-test"
    result = run(c, tmp_path / "results")
    assert result["status"] == "ERROR"
    with pytest.raises(ValueError, match="fresh directory"):
        run(c, tmp_path / "results")


def test_empty_junit_is_not_security_coverage(tmp_path):
    path = tmp_path / "empty.xml"
    path.write_text('<testsuite tests="0"/>')
    with pytest.raises(ValueError, match="nonempty"):
        junit_counts(path)


def test_render_uses_new_entry_point_and_serial_repeated_campaign(tmp_path):
    from dataclasses import asdict

    c = config()
    source = tmp_path / "component.yaml"
    source.write_text(yaml.safe_dump({"schema_version": 1, **asdict(c)}))
    base = render("component", source, tmp_path / "generated", "http://127.0.0.1:9090", repetitions=3)
    sma = yaml.safe_load(base.read_text())["sma"]
    assert "vita_fl_td.component_suite" in sma["modules"]["subprocess"]["config"]["treatment_command"]
    assert sma["measurements"] == []
    campaign = yaml.safe_load((base.parent / "campaign.yaml").read_text())
    assert campaign["repetitions"] == 3
    assert campaign["exclusive"] == ["vita-fl-test-deployment"]


def test_render_preserves_virtual_environment_interpreter(tmp_path, monkeypatch):
    from dataclasses import asdict

    interpreter = tmp_path / "venv" / "bin" / "python"
    interpreter.parent.mkdir(parents=True)
    interpreter.symlink_to(Path(sys.executable).resolve())
    monkeypatch.setattr(sys, "executable", str(interpreter))
    source = tmp_path / "component.yaml"
    source.write_text(yaml.safe_dump({"schema_version": 1, **asdict(config())}))
    base = render("component", source, tmp_path / "generated", "http://127.0.0.1:9090")
    command = yaml.safe_load(base.read_text())["sma"]["modules"]["subprocess"]["config"]["treatment_command"]
    assert shlex.split(command)[0] == str(interpreter)
