"""Reproduce this configured cloud run; credentials stay in the local environment.

Deployment preparation and reference approval are separate from the measured run.
Requires the runtime-hosted broker and Anvil and this campaign's dedicated CVM.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "vita-fl"))
from phala.deploy import read_environment  # noqa: E402

environment = dict(os.environ)
values = read_environment(ROOT / "vita-fl/.env.shared", ROOT / "vita-fl/.env.phala.anvil")
environment["PHALA_CLOUD_API_KEY"] = values["PHALA_CLOUD_API_KEY"]
environment["PATH"] = "/tmp/node-v24.18.0-linux-x64/bin:" + environment.get("PATH", "")
environment.update(json.loads((ROOT / "vita-fl/key_service/private/probe-v2.json").read_text()))
environment["TMPDIR"] = "/home/ramon/.vscode-tmp/vita-key-temp"
environment["PYTHONPATH"] = os.pathsep.join(
    str(ROOT / path) for path in ("vita-fl-td/src", "vita-fl", "sustainability-measurement-agent", "SMEW")
)
work = OUT / (sys.argv[1] if len(sys.argv) > 1 else "smew-run-01")
work.mkdir(mode=0o700, exist_ok=False)
command = [
    str(ROOT / "SMEW/.venv/bin/python"), "-m", "smew", "run", str(OUT / "sma.yaml"),
    "--workdir", str(work), "--command",
    str(ROOT / "sustainability-measurement-agent/.venv/bin/python") + " "
    + str(ROOT / "sustainability-measurement-agent/cli/main.py") + " run {config}",
    "--log-dir", str(work / "supervisor-logs"),
]
with (work / "console.log").open("w") as log:
    result = subprocess.run(command, env=environment, cwd=ROOT / "SMEW", stdout=log, stderr=subprocess.STDOUT)
print("SMEW/SMA execution exit:", result.returncode, "reports:", work, flush=True)
print((work / "console.log").read_text()[-3000:])
raise SystemExit(result.returncode)
