"""Durable raw observations, machine-readable verdicts, and JUnit output."""

from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
import xml.etree.ElementTree as ET
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path


class CheckFailed(AssertionError):
    pass


class ScenarioTimeout(TimeoutError):
    pass


class Cancelled(Exception):
    pass


class Results:
    def __init__(self, directory: Path, config):
        self.directory = directory.resolve()
        self.directory.mkdir(parents=True, exist_ok=True)
        self.started = time.perf_counter()
        condition = asdict(config)
        condition_id = hashlib.sha256(
            json.dumps(condition, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        self.data = {
            "schema_version": 1,
            "run_id": uuid.uuid4().hex,
            "scenario": config.scenario,
            "condition_id": condition_id,
            "condition": condition,
            "status": "ERROR",
            "checks": [],
            "started_at": datetime.now(timezone.utc).isoformat(),
            "timings_seconds": {},
            "errors": [],
            "measurement_errors": [],
            "boundary": "deployed-system",
            "context": config.context,
        }
        # Do not reuse results from a preceding campaign attempt.
        if (self.directory / "result.json").exists() or (self.directory / "observations.jsonl").exists():
            raise ValueError("result directory already contains a run; choose a fresh directory")
        self.write("configuration.json", condition)
        self.save()

    def write(self, name: str, value) -> None:
        path = self.directory / name
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(value, indent=2, default=str) + "\n")
        os.replace(tmp, path)

    def observe(self, name: str, value) -> None:
        record = {
            "elapsed_seconds": time.perf_counter() - self.started,
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "kind": name,
            "value": value,
        }
        with (self.directory / "observations.jsonl").open("a") as output:
            output.write(json.dumps(record, default=str) + "\n")

    def check(self, name: str, actual, expected=True) -> None:
        passed = actual == expected
        self.data["checks"].append({"name": name, "actual": actual, "expected": expected, "passed": passed})
        self.save()
        if not passed:
            raise CheckFailed(f"{name}: expected {expected!r}, observed {actual!r}")

    def save(self) -> None:
        self.data["elapsed_seconds"] = time.perf_counter() - self.started
        self.write("result.json", self.data)
        status = self.data["status"]
        suite = ET.Element(
            "testsuite",
            name="vita-fl",
            tests="1",
            failures=str(int(status == "FAIL")),
            errors=str(int(status in {"ERROR", "TIMEOUT"})),
            skipped=str(int(status == "SKIP")),
            time=str(self.data["elapsed_seconds"]),
        )
        case = ET.SubElement(
            suite,
            "testcase",
            classname="vita_fl_td",
            name=self.data["scenario"],
            time=str(self.data["elapsed_seconds"]),
        )
        if status != "PASS":
            tag = "failure" if status == "FAIL" else "skipped" if status == "SKIP" else "error"
            ET.SubElement(case, tag, message="; ".join(self.data["errors"]) or status).text = json.dumps(
                self.data["checks"]
            )
        ET.ElementTree(suite).write(self.directory / "junit.xml", encoding="utf-8", xml_declaration=True)
