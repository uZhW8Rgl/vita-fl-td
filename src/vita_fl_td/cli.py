"""CLI and SMA workload entry point. No deployment is contacted by plan/render."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import shutil
import signal
import statistics
import sys
import tempfile
import uuid
import zipfile
from dataclasses import asdict
from pathlib import Path

import yaml

from .config import SCENARIOS, Config, _url, load_config
from .results import Cancelled, Results


def boolean(value):
    if value.lower() not in {"true", "false"}:
        raise argparse.ArgumentTypeError("expected true or false")
    return value.lower() == "true"


def publish(directory: Path, destination: Path):
    destination.mkdir(parents=True, exist_ok=True)
    for filename in ("result.json", "junit.xml"):
        shutil.copyfile(directory / filename, destination / filename)
    # Logs can contain application diagnostics/credentials, so only explicit
    # evaluation artifacts are included in the transferable archive.
    names = (
        "result.json",
        "junit.xml",
        "configuration.json",
        "observations.jsonl",
        "chain.json",
        "chain-events.json",
        "roster.json",
        "inference.json",
        "security.json",
        "security-steps.jsonl",
        "cloud-agent.json",
        "cloud-agent-steps.jsonl",
        "transparency-audit.json",
        "transparency-evidence.zip",
        "observability.zip",
        "training-audit.json",
        "archive-replay.json",
        "training-history.json",
        "training-policy.json",
        "evaluation-evidence.zip",
        "failed-round-inputs-before.json",
        "failed-round-inputs-after.json",
    )
    temporary = destination / "run-artifacts.zip.tmp"
    with zipfile.ZipFile(temporary, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in names:
            path = directory / name
            if path.is_file():
                archive.write(path, name)
    os.replace(temporary, destination / "run-artifacts.zip")


def summarize(root: Path, output: Path):
    runs = {}
    valid_statuses = {"PASS", "FAIL", "ERROR", "TIMEOUT", "SKIP"}
    for path in sorted(root.rglob("result.json")):
        try:
            record = json.loads(path.read_text())
            if not isinstance(record, dict) or record.get("schema_version") != 1:
                raise ValueError("expected result schema 1")
            if not isinstance(record.get("run_id"), str) or not record["run_id"]:
                raise ValueError("missing run_id")
            if record.get("status") not in valid_statuses or not isinstance(record.get("scenario"), str):
                raise ValueError("unknown verdict or missing scenario")
            duration = record.get("elapsed_seconds")
            if (
                isinstance(duration, bool)
                or not isinstance(duration, (int, float))
                or not 0 <= duration < math.inf
            ):
                raise ValueError("invalid elapsed_seconds")
            condition = record.get("condition", {})
            if not isinstance(condition, dict) or not isinstance(condition.get("training", {}), dict):
                raise ValueError("invalid experiment condition")
            # Published copies and original artifacts describe the same attempt.
            # Conflicting copies must not silently replace one another.
            previous = runs.get(record["run_id"])
            if previous is not None and previous != record:
                raise ValueError("conflicting copies of the same run_id")
            runs[record["run_id"]] = record
        except (ValueError, OSError) as exc:
            raise ValueError(f"Cannot summarize {path}: {exc}") from exc
    if not runs:
        raise ValueError(f"No result.json attempts found under {root}")
    groups = {}
    for record in runs.values():
        # Full recorded conditions include endpoints, timeout, adapters and
        # image/commit context. Different treatments are never pooled together.
        condition_key = json.dumps(record.get("condition", {}), sort_keys=True, separators=(",", ":"))
        groups.setdefault((record["scenario"], condition_key), []).append(record)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="") as stream:
        fields = [
            "scenario",
            "condition_id",
            "worker_count",
            "client_limit",
            "rounds",
            "epoch",
            "model_submission_deadline_ms",
            "allowed_clients",
            "verify_inference",
            "context",
            "attempts",
            "passed",
            "failed",
            "errors",
            "timeouts",
            "skipped",
            "success_rate",
            "median_success_seconds",
            "p95_success_seconds",
        ]
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for (scenario, _), records in sorted(groups.items()):
            condition = records[0].get("condition", {})
            durations = sorted(r["elapsed_seconds"] for r in records if r["status"] == "PASS")
            counts = {s: sum(r["status"] == s for r in records) for s in valid_statuses}
            writer.writerow(
                {
                    "scenario": scenario,
                    "condition_id": records[0].get("condition_id", "unrecorded"),
                    **{
                        name: condition.get("training", {}).get(name, "")
                        for name in (
                            "worker_count",
                            "client_limit",
                            "rounds",
                            "epoch",
                            "model_submission_deadline_ms",
                        )
                    },
                    "allowed_clients": condition.get("allowed_clients", ""),
                    "verify_inference": condition.get("verify_inference", ""),
                    "context": json.dumps(condition.get("context", {}), sort_keys=True),
                    "attempts": len(records),
                    "passed": counts["PASS"],
                    "failed": counts["FAIL"],
                    "errors": counts["ERROR"],
                    "timeouts": counts["TIMEOUT"],
                    "skipped": counts["SKIP"],
                    "success_rate": counts["PASS"] / len(records),
                    "median_success_seconds": statistics.median(durations) if durations else "",
                    "p95_success_seconds": durations[math.ceil(0.95 * len(durations)) - 1]
                    if durations
                    else "",
                }
            )
    write_detail_tables(runs, groups, output)
    return len(runs)


def write_detail_tables(runs, groups, output):
    def write(suffix, fields, rows):
        path = output.with_name(output.stem + suffix + ".csv")
        with path.open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)

    def comparison_key(record):
        condition = dict(record.get("condition", {}))
        condition.pop("scenario", None)
        return hashlib.sha256(json.dumps(condition, sort_keys=True).encode()).hexdigest()

    baselines = {}
    for record in runs.values():
        if record["scenario"] == "normal":
            baselines.setdefault(comparison_key(record), []).append(record["run_id"])
    recovery, mutations, timings = [], [], []
    for record in runs.values():
        common = {key: record.get(key, "") for key in ("run_id", "condition_id", "status")}
        if record["scenario"] == "recovery":
            key = comparison_key(record)
            observed = record.get("timings_seconds", {})
            recovery.append(
                {
                    **common,
                    "comparison_id": key,
                    "baseline_run_ids": json.dumps(sorted(baselines.get(key, []))),
                    "quorum_block_timestamp_unix_seconds": record.get("recovery_quorum", {}).get(
                        "block_timestamp_unix_seconds", ""
                    ),
                    "quorum_transaction_hash": record.get("recovery_quorum", {}).get("transaction_hash", ""),
                    "aggregator_reselection_seconds": observed.get("aggregator_reselection", ""),
                    "recovery_publication_seconds": observed.get("recovery_publication", ""),
                    "elapsed_seconds": record["elapsed_seconds"],
                }
            )
        if record["scenario"] == "manipulation":
            checks = record.get("mutation_checks", [])
            for check in checks or [{"name": "unavailable", "actual": "; ".join(record.get("errors", []))}]:
                mutations.append(
                    {
                        **common,
                        **{
                            key: check.get(key, "")
                            for key in ("name", "expected", "actual", "passed", "elapsed_seconds")
                        },
                    }
                )
    for (scenario, _), records in sorted(groups.items()):
        names = sorted({key for record in records for key in record.get("timings_seconds", {})})
        for name in names:
            values = []
            for record in records:
                value = record.get("timings_seconds", {}).get(name)
                if record["status"] == "PASS" and type(value) in (int, float) and 0 <= value < math.inf:
                    values.append(value)
            values.sort()
            timings.append(
                {
                    "scenario": scenario,
                    "condition_id": records[0].get("condition_id", "unrecorded"),
                    "metric": name,
                    "attempts": len(records),
                    "measured_successes": len(values),
                    "missing_successes": sum(record["status"] == "PASS" for record in records) - len(values),
                    "median_success_seconds": statistics.median(values) if values else "",
                    "p95_success_seconds": values[math.ceil(0.95 * len(values)) - 1] if values else "",
                }
            )
    common = ["run_id", "condition_id", "status"]
    write(
        ".recovery",
        [
            *common,
            "comparison_id",
            "baseline_run_ids",
            "quorum_block_timestamp_unix_seconds",
            "quorum_transaction_hash",
            "aggregator_reselection_seconds",
            "recovery_publication_seconds",
            "elapsed_seconds",
        ],
        recovery,
    )
    write(".manipulations", [*common, "name", "expected", "actual", "passed", "elapsed_seconds"], mutations)
    write(
        ".timings",
        [
            "scenario",
            "condition_id",
            "metric",
            "attempts",
            "measured_successes",
            "missing_successes",
            "median_success_seconds",
            "p95_success_seconds",
        ],
        timings,
    )


def render(config_path: Path, destination: Path, prometheus: str):
    _url(prometheus, "prometheus")
    config = load_config(config_path)
    destination.mkdir(parents=True, exist_ok=True)
    executable = str(Path(sys.executable).absolute())
    import shlex

    command = shlex.join(
        [
            executable,
            "-m",
            "vita_fl_td",
            "run",
            "--config",
            str(config_path.resolve()),
            "--publish-artifacts",
            ".",
        ]
    )
    # A cancelled Phala operation may still be stopping before it can start
    # again. Allow both bounded transitions plus requests and artifact export.
    fault = config.faults
    cleanup_grace = 60 + config.upload_gate.get("timeout", 30)
    if fault:
        cleanup_grace += 6 * fault.get("timeout", 30)
        if fault.get("kind") == "phala":
            cleanup_grace += 2 * fault.get("transition_timeout", 180)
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
                        "treatment_parameters": {
                            "scenario": config.scenario,
                            **asdict(config.training),
                            "allowed_clients": config.allowed_clients,
                        },
                        "output_files": ["result.json", "junit.xml", "run-artifacts.zip"],
                        "result_status_file": "result.json",
                        "termination_grace_seconds": cleanup_grace,
                    },
                }
            },
            "observation": {
                "mode": "module",
                "module_trigger": "subprocess",
                "max_duration": f"{math.ceil(config.scenario_timeout_seconds + cleanup_grace)}s",
                "window": {"left": "10s", "right": "10s"},
            },
            "report": {"location": "reports/${startTime}_${runHash}", "format": "csv"},
            "measurements": [
                {
                    "successful_training_rounds": {
                        "type": "gauge",
                        "layer": "service",
                        "step": 5,
                        "unit": "rounds",
                        "query": 'dfl_successful_training_rounds{job="control-api"}',
                    }
                },
                {
                    "aborted_round_attempts": {
                        "type": "gauge",
                        "layer": "service",
                        "step": 5,
                        "unit": "rounds",
                        "query": 'dfl_aborted_round_attempts{job="control-api"}',
                    }
                },
                {
                    "transaction_gas": {
                        "type": "gauge",
                        "layer": "service",
                        "step": 5,
                        "unit": "gas",
                        "query": 'dfl_transaction_gas_used_total{job="control-api"}',
                    }
                },
            ],
        }
    }
    base = destination / "sma.yaml"
    base.write_text(yaml.safe_dump(sma, sort_keys=False))
    campaign = {
        "campaign": "vita-fl-normal",
        "base_config": str(base.resolve()),
        "repetitions": 3,
        "seed": 20260925,
        "context": config.context,
        "axes": {"treatment.model_submission_deadline_ms": [45000, 90000]},
        "exclusive": ["vita-fl-test-deployment"],
    }
    (destination / "campaign.yaml").write_text(yaml.safe_dump(campaign, sort_keys=False))


def recover(config, directory):
    from .faults import (
        CommandFaultController,
        CommandUploadGate,
        ControlUploadGate,
        DockerPauseController,
        PhalaFaultController,
        restore_pending,
    )

    failures = []
    fault_journal = directory / "worker-fault.json"
    try:
        if fault_journal.exists():
            record = json.loads(fault_journal.read_text())
            target = record["target"]
            settings = config.faults
            kind = settings.get("kind")
            if kind == "phala":
                controller = PhalaFaultController(
                    os.environ[settings.get("api_key_env", "PHALA_CLOUD_API_KEY")],
                    settings.get("target_allowlist", [target]),
                    **{
                        key: settings[key]
                        for key in (
                            "api_prefix",
                            "api_version",
                            "timeout",
                            "transition_timeout",
                            "poll_interval",
                        )
                        if key in settings
                    },
                )
            elif kind == "docker":
                controller = DockerPauseController(
                    settings.get("target_allowlist", [target]),
                    docker_argv=settings.get("docker_argv", ["docker"]),
                    timeout=settings.get("timeout", 30),
                )
            elif kind == "command":
                controller = CommandFaultController(
                    settings["pause_argv"],
                    settings["resume_argv"],
                    settings["inspect_argv"],
                    target_allowlist=settings.get("target_allowlist", [target]),
                    timeout=settings.get("timeout", 30),
                )
            else:
                raise ValueError("fault adapter configuration is required for recovery")
            restore_pending(controller, fault_journal)
    except Exception as exc:
        failures.append(f"worker restoration: {type(exc).__name__}: {exc}")
    try:
        gate_journal = directory / "upload-gate.json"
        if gate_journal.exists():
            record = json.loads(gate_journal.read_text())
            settings = config.upload_gate
            if settings.get("kind", "command") == "control":
                from .clients import Budget, Control

                control = Control(config, Budget(settings.get("timeout", 30)))
                try:
                    ControlUploadGate(control, gate_journal, record["run_id"]).cleanup()
                finally:
                    control.close()
            else:
                CommandUploadGate(
                    settings["gate_argv"],
                    settings["release_argv"],
                    gate_journal,
                    context=record["context"],
                    timeout=settings.get("timeout", 30),
                ).cleanup()
    except Exception as exc:
        failures.append(f"upload-gate release: {type(exc).__name__}: {exc}")
    if failures:
        raise RuntimeError("; ".join(failures))


def main(argv=None):
    parser = argparse.ArgumentParser(description="External VITA-FL evaluation driver")
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("run", "plan", "render", "recover"):
        child = sub.add_parser(action)
        child.add_argument("--config", type=Path, required=True)
        if action in {"run", "plan"}:
            child.add_argument("--scenario", choices=SCENARIOS)
            for name in (
                "worker_count",
                "client_limit",
                "rounds",
                "epoch",
                "model_submission_deadline_ms",
                "allowed_clients",
            ):
                flags = list(dict.fromkeys(["--" + name, "--" + name.replace("_", "-")]))
                child.add_argument(*flags, dest=name, type=int)
            child.add_argument("--verify-inference", "--verify_inference", type=boolean)
        if action == "run":
            child.add_argument("--output", type=Path)
            child.add_argument("--publish-artifacts", type=Path)
        elif action == "render":
            child.add_argument("--output", type=Path, default=Path("generated"))
            child.add_argument("--prometheus", default="http://127.0.0.1:9090")
        elif action == "recover":
            child.add_argument("--run-directory", type=Path, required=True)
    summary = sub.add_parser("summarize")
    summary.add_argument("root", type=Path)
    summary.add_argument("--output", type=Path, default=Path("summary.csv"))
    args = parser.parse_args(argv)
    if args.action == "summarize":
        try:
            count = summarize(args.root, args.output)
        except (ValueError, OSError) as exc:
            print(str(exc), file=sys.stderr)
            return 2
        print(f"Summarized {count} attempts into {args.output}")
        return 0
    overrides = {
        key: value
        for key, value in vars(args).items()
        if key
        in {
            "scenario",
            "worker_count",
            "client_limit",
            "rounds",
            "epoch",
            "model_submission_deadline_ms",
            "allowed_clients",
            "verify_inference",
        }
    }
    directory = None
    try:
        config = load_config(args.config, overrides)
        if args.action == "plan":
            print(json.dumps(asdict(config), indent=2))
            return 0
        if args.action == "render":
            render(args.config, args.output, args.prometheus)
            print(f"Wrote SMA/SMEW configuration to {args.output}")
            return 0
        if args.action == "recover":
            recover(config, args.run_directory)
            print("Restored all configured pending fault journals")
            return 0
        directory = args.output or Path("results") / uuid.uuid4().hex
        from .runner import Runner

        runner = Runner(config, directory)
        previous = signal.getsignal(signal.SIGTERM)

        def cancel(signum, frame):
            # Ignore repeated TERM while the first one performs restoration.
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            raise Cancelled("received SIGTERM")

        signal.signal(signal.SIGTERM, cancel)
        try:
            result = runner.run()
        finally:
            signal.signal(signal.SIGTERM, previous)
        if args.publish_artifacts:
            publish(directory, args.publish_artifacts)
        print(
            json.dumps({"status": result["status"], "run_id": result["run_id"], "directory": str(directory)})
        )
        return {"PASS": 0, "FAIL": 1, "ERROR": 2, "TIMEOUT": 3, "SKIP": 4}[result["status"]]
    except (Exception, KeyboardInterrupt) as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        # A failed preflight must overwrite SMA's latest result too; otherwise
        # the preceding successful workload could accidentally be reused.
        if args.action == "run":
            directory = (
                Path(tempfile.mkdtemp(prefix="vita-fl-preflight-", dir="."))
                if directory is None or (directory / "result.json").exists()
                else directory
            )
            result = Results(directory, Config())
            result.data["scenario"] = getattr(args, "scenario", None) or "preflight"
            result.data["errors"].append(f"{type(exc).__name__}: {exc}")
            result.save()
            if args.publish_artifacts:
                publish(directory, args.publish_artifacts)
        return 2


if __name__ == "__main__":
    sys.exit(main())
