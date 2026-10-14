"""Collect terminal suite outcomes and public reproducibility records only."""

import hashlib, json, zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
attempts = []
for folder in sorted(HERE.glob("*-smew*")):
    if not folder.is_dir():
        continue
    summary = folder / "summary.json"
    if not summary.exists():
        continue
    report = json.loads(summary.read_text())
    records = []
    for result in folder.glob("results/*/result.json"):
        data = json.loads(result.read_text())
        records.append(
            {
                "path": str(result.relative_to(HERE)),
                "run_id": data["run_id"],
                "status": data["status"],
                "assertions": len(data["checks"]),
                "failed_assertions": [c["name"] for c in data["checks"] if not c["passed"]],
                "boundary": data.get("boundary"),
                "sha256": hashlib.sha256(result.read_bytes()).hexdigest(),
            }
        )
    attempts.append({"folder": folder.name, "supervisor": report, "driver_reports": records})
findings = {
    "schema_version": 1,
    "execution_stack": "SMEW -> SMA -> vita-fl-td",
    "attempts": attempts,
    "scope": {
        "contract_matrix": "source-bound production contracts, genuine full enrollment, signed synthetic commitments and mined negative calls",
        "whole_cvm_restart": "receiver unavailable; ERROR preserved, not HTTP authentication rejection",
        "native_receiver_restart": "actual receiver-process replacement inside same workload; keys and TLS identity retained",
        "faults": "actual live storage/DNS/response manipulation in dedicated measured test images",
        "forensic_storage": "excluded; prior extra persistent-volume fixture unchanged",
    },
}
(HERE / "suite-live-findings.json").write_text(json.dumps(findings, indent=2) + "\n")
eligible = []
for path in HERE.rglob("*"):
    if not path.is_file() or any(
        part.startswith(".") or part == "__pycache__" for part in path.relative_to(HERE).parts
    ):
        continue
    if ".private." in path.name or "supervisor-logs" in path.parts or "subprocess_logs" in path.parts:
        continue
    if path.suffix not in {".json", ".jsonl", ".xml", ".yaml", ".py", ".sol", ".mjs", ".zip"}:
        continue
    if path.name.startswith("suite-live-") and path.name != "suite-live-findings.json":
        continue
    if "contract-build-cache" in path.parts:
        continue
    eligible.append(path)
pins = {str(path.relative_to(HERE)): hashlib.sha256(path.read_bytes()).hexdigest() for path in eligible}
(HERE / "suite-live-manifest.json").write_text(
    json.dumps({"schema_version": 1, "files": pins}, indent=2) + "\n"
)
with zipfile.ZipFile(HERE / "suite-live-reproduction.zip", "w", zipfile.ZIP_DEFLATED) as archive:
    for path in eligible:
        archive.write(path, path.relative_to(HERE))
    archive.write(HERE / "suite-live-manifest.json", "suite-live-manifest.json")
print(
    json.dumps(
        {
            "terminal_campaign_attempts": len(attempts),
            "public_files": len(eligible),
            "outcomes": {
                v: sum(a["supervisor"]["status"] == v for a in attempts) for v in ["PASS", "FAIL", "ERROR"]
            },
        }
    )
)
