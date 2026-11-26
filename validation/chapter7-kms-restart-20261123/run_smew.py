"""Run the dedicated inference campaign through SMEW and SMA."""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml
from campaign_workspace import temporary_environment, work_directory
from deploy_worker import HERE, ROOT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deployment", type=Path, required=True)
    parser.add_argument("--platform-policy", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--keys-only", action="store_true")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="kms-resume-", dir=work_directory()) as temporary:
        interpreter = sys.executable
        scenario = [
            interpreter,
            str(HERE / "kms_inference.py"),
            "--deployment",
            str(args.deployment.resolve()),
            "--platform-policy",
            str(args.platform_policy.resolve()),
            "--output",
            ".",
        ]
        output_files = ["result.json", "junit.xml", "publication.json", "observations.jsonl"]
        if args.keys_only:
            scenario.append("--keys-only")
        else:
            output_files.extend(["before-inference.json", "after-inference.json"])
        config = {
            "sma": {
                "version": "0.2.0",
                "services": {},
                "modules": {
                    "subprocess": {
                        "module": "SubprocessRunner",
                        "config": {
                            "workdir": ".",
                            "treatment_command": shlex.join(scenario),
                            "treatment_parameters": {},
                            "output_files": output_files,
                            "result_status_file": "result.json",
                            "termination_grace_seconds": 600,
                        },
                    },
                },
                "observation": {
                    "mode": "module",
                    "module_trigger": "subprocess",
                    "max_duration": "3600s",
                    "window": {"left": "1s", "right": "1s"},
                },
                "report": {"location": "reports/${startTime}_${runHash}", "format": "csv"},
                "measurements": [],
            },
        }
        config_path = output / "sma.yaml"
        config_path.write_text(yaml.safe_dump(config, sort_keys=False))
        env = os.environ.copy()
        env.update(temporary_environment(temporary))
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = os.pathsep.join(
            str(ROOT / part)
            for part in ("SMEW", "sustainability-measurement-agent", "vita-fl", "vita-fl-td/src")
        )
        sma_python = ROOT / "sustainability-measurement-agent/.venv/bin/python"
        sma_cli = ROOT / "sustainability-measurement-agent/cli/main.py"
        command = [
            str(ROOT / "SMEW/.venv/bin/python"),
            "-m",
            "smew",
            "run",
            str(config_path),
            "--workdir",
            str(output),
            "--command",
            shlex.join([str(sma_python), str(sma_cli), "run", "{config}"]),
            "--log-dir",
            str(output / "supervisor-logs"),
        ]
        with (output / "smew-console.log").open("x") as log:
            return subprocess.run(
                command, cwd=ROOT / "SMEW", env=env, stdout=log, stderr=subprocess.STDOUT
            ).returncode


if __name__ == "__main__":
    sys.exit(main())
