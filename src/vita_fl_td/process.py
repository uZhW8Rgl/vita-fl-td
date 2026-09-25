"""Bounded commands, without shell interpolation, including descendant cleanup."""

from __future__ import annotations

import json
import os
import signal
import subprocess
from pathlib import Path

from .results import ScenarioTimeout


def terminate(process):
    for sig, seconds in ((signal.SIGTERM, 3), (signal.SIGKILL, 3)):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            break
        try:
            process.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            continue
        # The group can still have descendants after its leader exits.
        if sig == signal.SIGTERM:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        break


def run_json_command(command, payload, output: Path, timeout: float, *, cwd=None):
    if not isinstance(command, list) or not command or not all(isinstance(x, str) and x for x in command):
        raise ValueError("command must be a nonempty argv list")
    # The bridge writes its structured response to stdout; raw third-party
    # output stays in a separately permission-restricted diagnostic file.
    output.parent.mkdir(parents=True, exist_ok=True)
    diagnostic = output.with_suffix(".stderr.log")
    with diagnostic.open("w") as stderr:
        os.chmod(diagnostic, 0o600)
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=stderr,
            text=True,
            cwd=cwd,
            start_new_session=True,
        )
        try:
            stdout, _ = process.communicate(json.dumps(payload), timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            terminate(process)
            process.communicate()
            raise ScenarioTimeout("inference command exceeded the remaining scenario budget") from exc
        except BaseException:
            terminate(process)
            raise
    if process.returncode != 0:
        raise RuntimeError(
            f"inference command exited {process.returncode}; inspect the protected diagnostic log"
        )
    value = json.loads(stdout)
    if not isinstance(value, dict):
        raise ValueError("inference command must return a JSON object")
    output.write_text(json.dumps(value, indent=2) + "\n")
    return value
