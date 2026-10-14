"""Render SMEW/SMA jobs for security suites and independent audits, no execution."""

from __future__ import annotations

import argparse
import math
import shlex
import sys
from dataclasses import asdict
from pathlib import Path

import yaml

from .config import _positive, _url


def render(kind, config_path, destination, prometheus, *, repetitions=3, cleanup_grace=300):
    _url(prometheus, "prometheus")
    _positive(cleanup_grace, "cleanup_grace")
    if type(repetitions) is not int or repetitions <= 0:
        raise ValueError("positive integer repetitions required")
    if kind == "evidence":
        from .evidence_experiments import load

        config = load(config_path)
        module, budget = "evidence_experiments", config.timeout_seconds
    elif kind == "cloud":
        from .cloud_experiments import load

        config = load(config_path)
        module, budget = "cloud_experiments", config.timeout_seconds
    elif kind == "live-fault":
        from .live_fault_experiments import load

        config = load(config_path)
        module, budget = "live_fault_experiments", config.timeout_seconds
    elif kind == "live-contract":
        from .live_contract_experiments import load

        config = load(config_path)
        module, budget = "live_contract_experiments", config.timeout_seconds
    elif kind == "component":
        from .component_suite import load

        config = load(config_path)
        module, budget = "component_suite", config.timeout_seconds
    elif kind == "suite":
        from .evaluation_suite import load

        config = load(config_path)
        module, budget = "evaluation_suite", config.timeout_seconds
    elif kind == "audit":
        from .audit_cli import AuditConfig

        value = yaml.safe_load(Path(config_path).read_text())
        if not isinstance(value, dict) or value.pop("schema_version", None) != 1:
            raise ValueError("audit schema 1 required")
        config = AuditConfig(**value)
        config.validate()
        module, budget = "audit_cli", 1800
    else:
        raise ValueError("unknown evaluation workload")
    destination = Path(destination).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    command = shlex.join(
        [
            # Resolving a venv interpreter symlink selects the base Python and
            # loses the installed driver and its dependencies in SMA children.
            str(Path(sys.executable).absolute()),
            "-m",
            "vita_fl_td." + module,
            "--config",
            str(Path(config_path).resolve()),
            "--publish-artifacts",
            ".",
        ]
    )
    sma = {
        "sma": {
            "version": "0.2.0",
            "services": {"prometheus": {"address": prometheus}},
            "modules": {
                "subprocess": {
                    "module": "SubprocessRunner",
                    "config": {
                        "workdir": ".",
                        "treatment_command": command,
                        "treatment_parameters": {},
                        "output_files": ["result.json", "junit.xml", "run-artifacts.zip"],
                        "result_status_file": "result.json",
                        "termination_grace_seconds": cleanup_grace,
                    },
                }
            },
            "observation": {
                "mode": "module",
                "module_trigger": "subprocess",
                "max_duration": f"{math.ceil(budget + cleanup_grace)}s",
                "window": {"left": "10s", "right": "10s"},
            },
            "report": {"location": "reports/${startTime}_${runHash}", "format": "csv"},
            # Add measured, present targets deliberately. A local test has no Phala
            # resource measurements simply because its supervisor ran in Kubernetes.
            "measurements": [],
        }
    }
    base = destination / "sma.yaml"
    base.write_text(yaml.safe_dump(sma, sort_keys=False))
    campaign = {
        "campaign": "vita-fl-" + config.scenario,
        "base_config": str(base),
        "repetitions": repetitions,
        "seed": 20261012,
        "context": {**config.context, "evaluation_kind": kind, "condition": asdict(config)},
        "axes": {},
        "exclusive": ["vita-fl-test-deployment"],
    }
    (destination / "campaign.yaml").write_text(yaml.safe_dump(campaign, sort_keys=False))
    return base


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--kind",
        choices=["component", "suite", "audit", "cloud", "evidence", "live-contract", "live-fault"],
        required=True,
    )
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--prometheus", required=True)
    parser.add_argument("--repetitions", type=int, default=3)
    args = parser.parse_args(argv)
    print(render(args.kind, args.config, args.output, args.prometheus, repetitions=args.repetitions))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
