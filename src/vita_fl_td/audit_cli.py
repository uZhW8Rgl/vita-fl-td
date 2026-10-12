"""SMEW-compatible training and archive audit entry points."""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .results import Results


@dataclass
class AuditConfig:
    scenario: str
    policy_file: str
    history_file: str | None = None
    artifact_directory: str | None = None
    archive_file: str | None = None
    vita_repo: str | None = None
    owner: bool = False
    trust_log_time: bool = False
    context: dict = field(default_factory=dict)

    def validate(self):
        from .config import _json_context

        if self.scenario not in {"training-audit", "archive-replay"}:
            raise ValueError("unknown audit scenario")
        if type(self.owner) is not bool or type(self.trust_log_time) is not bool:
            raise ValueError("explicit boolean audit scope required")
        _json_context(self.context, "context")
        required = [self.policy_file]
        if self.scenario == "training-audit":
            required += [self.history_file, self.artifact_directory]
        else:
            required += [self.archive_file, self.vita_repo, str(self.policy_file) + ".receiver.json"]
        if any(not isinstance(p, str) or not p or not Path(p).exists() for p in required):
            raise ValueError("existing policy and audit inputs required")


def execute(config, output):
    config.validate()
    result = Results(Path(output), config)
    try:
        policy = json.loads(Path(config.policy_file).read_text())
        if config.scenario == "training-audit":
            from .training_audit import audit_history

            raw = Path(config.history_file).read_bytes()
            # A block hash alone does not authenticate arbitrary offline RPC
            # responses. Pin the entire exported history independently as well.
            if hashlib.sha256(raw).hexdigest() != policy["history_sha256"]:
                raise ValueError("history differs from locally pinned export")
            artifacts = None
            if config.artifact_directory:
                root = Path(config.artifact_directory).resolve()
                manifest = json.loads((root / "manifest.json").read_text())
                artifacts = {}
                for round_number, files in manifest.items():
                    artifacts[round_number] = {}
                    for key, filename in files.items():
                        target = (root / filename).resolve()
                        if not target.is_relative_to(root) or target.stat().st_size > 32 * 1024 * 1024:
                            raise ValueError("invalid encrypted-artifact path/size")
                        artifacts[round_number][key] = target.read_bytes()
            if artifacts is None:
                raise ValueError("complete audit requires encrypted artifacts")
            report = audit_history(json.loads(raw), policy, artifacts=artifacts)
            result.write("training-audit.json", report)
            result.check("training_history_authenticated", report["ok"], True)
        elif config.scenario == "archive-replay":
            from .archive_replay import replay

            report = replay(
                config.archive_file,
                config.policy_file,
                vita_repo=config.vita_repo,
                owner=config.owner,
                trust_log_time=config.trust_log_time,
            )
            result.write("archive-replay.json", report)
            result.check("public_archive_verified", report["ok"], True)
            result.check("declared_owner_scope", report["owner_checked"], config.owner)
            result.data["verification_scope"] = "owner-and-public" if config.owner else "public-only"
        else:
            raise ValueError("unknown audit scenario")
        result.data["status"] = "PASS"
    except Exception as exc:
        result.data["status"] = "ERROR"
        result.data["errors"].append("audit failed: " + type(exc).__name__)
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
    cfg = yaml.safe_load(args.config.read_text())
    if not isinstance(cfg, dict) or cfg.pop("schema_version", None) != 1:
        raise ValueError("audit schema 1 required")
    config = AuditConfig(**cfg)
    config.validate()
    if args.plan:
        from dataclasses import asdict

        print(json.dumps(asdict(config), indent=2))
        return 0
    from .process import cancellation_signals

    with cancellation_signals():
        report = execute(config, args.output)
    if args.publish_artifacts:
        from .cli import publish

        publish(args.output, args.publish_artifacts)
    print(json.dumps({"status": report["status"], "run_id": report["run_id"]}))
    return 0 if report["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
