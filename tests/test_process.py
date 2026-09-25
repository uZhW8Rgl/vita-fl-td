import sys

import pytest

from vita_fl_td.process import run_json_command
from vita_fl_td.results import ScenarioTimeout


def test_command_preserves_json_stdin_and_output(tmp_path):
    command = [sys.executable, "-c", "import json,sys; print(json.dumps({'received':json.load(sys.stdin)}))"]
    result = run_json_command(command, {"literal": "$(do-not-execute)"}, tmp_path / "result.json", 5)
    assert result == {"received": {"literal": "$(do-not-execute)"}}


def test_crash_is_not_a_successful_security_rejection(tmp_path):
    with pytest.raises(RuntimeError, match="exited 1"):
        run_json_command(
            [sys.executable, "-c", "raise RuntimeError('broken verifier')"], {}, tmp_path / "result.json", 5
        )
    assert not (tmp_path / "result.json").exists()


def test_hanging_inference_command_is_bounded(tmp_path):
    with pytest.raises(ScenarioTimeout):
        run_json_command(
            [sys.executable, "-c", "import time; time.sleep(60)"], {}, tmp_path / "result.json", 0.1
        )


def test_shell_string_is_refused(tmp_path):
    with pytest.raises(ValueError, match="argv"):
        run_json_command("python -c 'print(1)'", {}, tmp_path / "result.json", 1)
