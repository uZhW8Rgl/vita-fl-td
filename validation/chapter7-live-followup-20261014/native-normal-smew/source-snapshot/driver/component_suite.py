"""Run versioned security regressions as an SMA workload, with a local boundary."""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .config import _command_available, _json_context, _positive
from .process import terminate
from .results import CheckFailed, Results, ScenarioTimeout

GROUPS = {
    "evidence-mutation": ("vita", ["agent/tests/test_evaluation_context.py"]),
    "transport-context": (
        "vita",
        ["agent/tests/test_evaluation_transport.py", "tee_inference/tests/test_ratls_authorization.py"],
    ),
    "artifact-failure": (
        "vita",
        [
            "tee_inference/tests/test_attested_service.py",
            "tee_inference/tests/test_inference_service.py::LazyModelLoadingTests",
        ],
    ),
    "input-provenance": ("vita", ["dfl/neural_network/tests/test_evaluation_provenance.py"]),
    "learning-metrics": ("vita", ["dfl/neural_network/tests/test_evaluation_metrics.py"]),
    "history-audit": ("td", ["tests/test_training_audit.py", "tests/test_training_export.py"]),
    "archive-replay": ("td", ["tests/test_archive_replay.py", "tests/test_hardware_probe.py"]),
    "suite-oracles": ("td", ["tests/test_evaluation_suite.py", "tests/test_fault_probe.py"]),
    "key-sealing": ("node", ["test/evaluation_key_probe.test.js", "test/participant_key.test.js"]),
    "score-authority": ("forge", []),
}


@dataclass
class ComponentConfig:
    vita_repo: str
    td_repo: str
    python: str = sys.executable
    node: str = "node"
    forge: str = "forge"
    solc: str = "solc"
    groups: list[str] = field(default_factory=lambda: list(GROUPS))
    timeout_seconds: float = 1200
    context: dict = field(default_factory=dict)
    scenario: str = "component-security"

    def validate(self):
        if (
            self.scenario != "component-security"
            or not self.groups
            or len(set(self.groups)) != len(self.groups)
        ):
            raise ValueError("unique component-security groups required")
        if set(self.groups) - set(GROUPS):
            raise ValueError("unknown component test group")
        _positive(self.timeout_seconds, "timeout_seconds")
        _json_context(self.context, "context")
        for path in (self.vita_repo, self.td_repo):
            if not Path(path).is_dir():
                raise ValueError("existing verifier and driver checkouts required")


def load(path):
    source = Path(path).resolve()
    value = yaml.safe_load(source.read_text())
    if not isinstance(value, dict) or value.pop("schema_version", None) != 1:
        raise ValueError("component config schema 1 required")
    for field_name in ("vita_repo", "td_repo"):
        if isinstance(value.get(field_name), str):
            value[field_name] = str((source.parent / value[field_name]).resolve())
    config = ComponentConfig(**value)
    config.validate()
    return config


def junit_counts(path):
    root = ET.parse(path).getroot()
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    # Use leaf suites to avoid double counting hierarchical aggregate attributes.
    suites = [s for s in suites if not s.findall("testsuite")]
    counts = {k: sum(int(s.get(k, "0")) for s in suites) for k in ("tests", "failures", "errors", "skipped")}
    if counts["tests"] <= 0 or any(n < 0 for n in counts.values()):
        raise ValueError("nonempty JUnit suite required")
    return counts


def run(config, output):
    config.validate()
    result = Results(Path(output), config)
    result.data["boundary"] = "local-component-tests-with-synthetic-provider-boundaries"
    deadline = time.monotonic() + config.timeout_seconds
    env = {
        **os.environ,
        "PYTHONPATH": str(Path(config.td_repo).resolve() / "src")
        + os.pathsep
        + str(Path(config.vita_repo).resolve()),
    }
    try:
        for name in config.groups:
            kind, files = GROUPS[name]
            cwd = Path(config.vita_repo if kind == "vita" else config.td_repo).resolve()
            junit = result.directory / (name + ".component.xml")
            if kind in {"vita", "td"}:
                commands = [[config.python, "-m", "pytest", *files, "-q", "--junitxml=" + str(junit)]]
            elif kind == "node":
                cwd = Path(config.vita_repo).resolve() / "dfl/node_server"
                commands = [[config.node, "--test-reporter=tap", file] for file in files]
            else:
                cwd = Path(config.vita_repo).resolve() / "smart_contracts"
                commands = [
                    [
                        config.forge,
                        "test",
                        "--use",
                        config.solc,
                        "--junit",
                        "--out",
                        str(result.directory / "forge-out"),
                        "--cache-path",
                        str(result.directory / "forge-cache"),
                        "--match-path",
                        "test/*.t.sol",
                    ]
                ]
            started = time.monotonic()
            for index, command in enumerate(commands):
                _command_available(command, name)
                timeout = deadline - time.monotonic()
                if timeout <= 0:
                    raise ScenarioTimeout("component suite deadline")
                path = result.directory / f"{name}-{index}.private.log"
                with path.open("w") as log:
                    os.chmod(path, 0o600)
                    process = subprocess.Popen(
                        command,
                        cwd=cwd,
                        env=env,
                        stdout=log,
                        stderr=subprocess.STDOUT,
                        start_new_session=True,
                    )
                    try:
                        code = process.wait(timeout=timeout)
                    except subprocess.TimeoutExpired:
                        terminate(process)
                        raise ScenarioTimeout("component command deadline") from None
                    except BaseException:
                        terminate(process)
                        raise
                # pytest 1 means a failed assertion; 2/3/4/5 are setup/execution errors.
                if code and (kind not in {"vita", "td"} or code != 1):
                    raise RuntimeError("component command failed")
                if kind == "node":
                    text = path.read_text()
                    count = re.search(r"^# pass (\d+)$", text, re.M)
                    if not count or int(count[1]) <= 0 or not re.search(r"^# fail 0$", text, re.M):
                        raise ValueError("nonempty successful Node test suite required")
                    result.observe(name, {"tests": int(count[1]), "boundary": "local-node"})
                else:
                    if kind == "forge":
                        raw = path.read_text()
                        start = raw.find("<?xml")
                        if start < 0:
                            start = raw.find("<testsuites")
                        if start < 0:
                            raise ValueError("Foundry JUnit report missing")
                        end = raw.rfind("</testsuites>") + len("</testsuites>")
                        junit.write_text(raw[start:end])
                    counts = junit_counts(junit)
                    result.observe(name, {**counts, "boundary": "local-" + kind})
                    result.check(name + ":no_errors", counts["errors"], 0)
                    result.check(name + ":no_skipped_cases", counts["skipped"], 0)
                    result.check(name + ":no_failures", counts["failures"], 0)
                result.check(name + f":exit_{index}", code, 0)
            result.data["timings_seconds"][name] = time.monotonic() - started
        result.data["status"] = "PASS"
    except CheckFailed:
        result.data["status"] = "FAIL"
        result.data["errors"].append("component assertion or required test coverage failed")
    except ScenarioTimeout:
        result.data["status"] = "TIMEOUT"
    except Exception:
        result.data["status"] = "ERROR"
        result.data["errors"].append("component toolchain or report unavailable")
    finally:
        result.save()
    return result.data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("results") / secrets.token_hex(16))
    parser.add_argument("--publish-artifacts", type=Path)
    parser.add_argument("--plan", action="store_true")
    args = parser.parse_args(argv)
    config = load(args.config)
    if args.plan:
        from dataclasses import asdict

        print(json.dumps(asdict(config), indent=2))
        return 0
    from .process import cancellation_signals

    with cancellation_signals():
        report = run(config, args.output)
    if args.publish_artifacts:
        from .cli import publish

        publish(args.output, args.publish_artifacts)
    print(
        json.dumps({"status": report["status"], "boundary": report["boundary"], "run_id": report["run_id"]})
    )
    return {"PASS": 0, "FAIL": 1, "ERROR": 2, "TIMEOUT": 3}[report["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
