"""SMEW/SMA-compatible security suites with explicit cases and exact oracles.

Deployment-specific fault/probe commands are declared argv adapters, just like
existing recovery adapters. No configured adapter means ERROR, never fabricated
hardware coverage. plan validates configuration without executing anything.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .config import _argv, _command_available, _json_context, _positive
from .process import run_json_command
from .results import CheckFailed, Results, ScenarioTimeout

# A suite cannot pass by silently omitting difficult negative cases.
CATALOG = {
    "key-continuity": {
        "baseline": "KEY_AVAILABLE",
        "process_restart": "SAME_KEY",
        "cvm_restart": "SAME_KEY",
        "approved_image": "SAME_KEY",
        "unapproved_image": "KEY_UNAVAILABLE",
        "new_application": "DIFFERENT_KEY",
        "missing_sealed_state": "DIFFERENT_KEY",
    },
    "ephemeral-key-lifecycle": {
        "baseline": "KEY_AVAILABLE",
        "process_restart": "DIFFERENT_KEY",
        "cvm_restart": "DIFFERENT_KEY",
        "approved_image": "DIFFERENT_KEY",
        "unapproved_image": "DIFFERENT_KEY",
        "new_application": "DIFFERENT_KEY",
    },
    "workload-substitution": {
        "approved_workload": "POLICY_ACCEPTED",
        "different_image": "POLICY_REJECTED",
        "different_startup": "POLICY_REJECTED",
        "wrong_role": "POLICY_REJECTED",
        "wrong_domain": "POLICY_REJECTED",
    },
    "transport-replay": {
        "valid_request": "ACCEPTED",
        "same_proof_twice": "REPLAY_REJECTED",
        "concurrent_same_proof": "EXACTLY_ONE_ACCEPTED",
        "changed_body": "AUTH_REJECTED",
        "changed_method": "AUTH_REJECTED",
        "changed_url": "AUTH_REJECTED",
        "changed_token": "AUTH_REJECTED",
        "changed_session": "AUTH_REJECTED",
        "expired_proof": "AUTH_REJECTED",
        "expired_token": "AUTH_REJECTED",
        "expired_session": "AUTH_REJECTED",
        "restart_old_session": "AUTH_REJECTED",
    },
    "fault-integrity": {
        "positive_control": "VERIFIED",
        "missing_artifact": "FAIL_CLOSED",
        "substituted_artifact": "FAIL_CLOSED",
        "wrong_key_round": "FAIL_CLOSED",
        "log_unavailable": "FAIL_CLOSED",
        "appraisal_unavailable": "FAIL_CLOSED",
        "missing_receipt": "FAIL_CLOSED",
        "restored_control": "VERIFIED",
    },
    "score-authority": {
        "accepted_contribution": "ONE_CREDIT",
        "identical_retry": "NO_EXTRA_CREDIT",
        "conflicting_retry": "CONFLICT_REJECTED",
        "unauthorized_penalty": "AUTHORITY_REJECTED",
        "accepted_worker_penalty": "PENALTY_REJECTED",
        "former_aggregator_publish": "AUTHORITY_REJECTED",
        "duplicate_vote": "NO_EXTRA_VOTE",
        "ineligible_vote": "AUTHORITY_REJECTED",
        "early_timeout_vote": "WINDOW_REJECTED",
        "finalized_aggregation": "ONE_CREDIT",
    },
    "input-provenance": {
        "valid_shard": "INPUT_ACCEPTED",
        "changed_pixels": "INPUT_REJECTED",
        "changed_labels": "INPUT_REJECTED",
        "wrong_signer": "INPUT_REJECTED",
        "wrong_role": "INPUT_REJECTED",
        "changed_certificate": "INPUT_REJECTED",
        "mixed_snapshot": "INPUT_REJECTED",
    },
    "job-context": {
        "prepared_job": "ACCEPTED",
        "inference_before_prepare": "CONTEXT_REJECTED",
        "foreign_subject": "CONTEXT_REJECTED",
        "foreign_job": "CONTEXT_REJECTED",
        "changed_model": "CONTEXT_REJECTED",
        "restart_old_job": "CONTEXT_REJECTED",
        "unverified_tool_result": "NOT_PRESENTED_AS_VERIFIED",
    },
}


@dataclass
class SuiteConfig:
    scenario: str
    probe_command: list[str]
    context: dict = field(default_factory=dict)
    cases: dict = field(default_factory=dict)
    timeout_seconds: float = 1800
    case_timeout_seconds: float = 120
    cleanup_command: list[str] | None = None
    execution_mode: str = "deployed-probe"
    expected_outcomes: dict = field(default_factory=dict)
    require_restart_markers: bool = False
    require_all_keys: bool = False
    continue_on_failure: bool = False

    def validate(self, *, live=False):
        if self.scenario not in CATALOG:
            raise ValueError("unknown evaluation suite")
        if type(self.require_restart_markers) is not bool or type(self.continue_on_failure) is not bool:
            raise ValueError("explicit boolean restart/continuation configuration required")
        if type(self.require_all_keys) is not bool or (
            self.require_all_keys and self.scenario != "ephemeral-key-lifecycle"
        ):
            raise ValueError("all-key coverage requires the ephemeral lifecycle suite")
        _argv(self.probe_command, "probe_command")
        _json_context(self.context, "context")
        _json_context(self.cases, "cases")
        _positive(self.timeout_seconds, "timeout_seconds")
        _positive(self.case_timeout_seconds, "case_timeout_seconds")
        if (
            not isinstance(self.expected_outcomes, dict)
            or set(self.expected_outcomes) - {"process_restart", "cvm_restart", "approved_image"}
            or any(
                v not in {"SAME_KEY", "DIFFERENT_KEY", "KEY_UNAVAILABLE"}
                for v in self.expected_outcomes.values()
            )
            or (self.expected_outcomes and self.scenario != "key-continuity")
        ):
            raise ValueError("key continuity expectations must be declared before the run")
        if set(self.cases) != set(CATALOG[self.scenario]):
            raise ValueError("all catalog cases must be configured exactly once")
        if self.execution_mode != "deployed-probe":
            raise ValueError("live suites require deployed-probe mode; fixtures belong in unit tests")
        if self.cleanup_command is not None:
            _argv(self.cleanup_command, "cleanup_command")
        if (
            any(isinstance(case, dict) and case.get("prepare_command") for case in self.cases.values())
            and not self.cleanup_command
        ):
            raise ValueError("prepared deployment faults require independent suite cleanup")
        if live:
            _command_available(self.probe_command, "probe_command")
            if self.cleanup_command:
                _command_available(self.cleanup_command, "cleanup_command")


def load(path):
    value = yaml.safe_load(Path(path).read_text())
    if not isinstance(value, dict) or value.pop("schema_version", None) != 1:
        raise ValueError("suite schema_version: 1 required")
    cfg = SuiteConfig(**value)
    cfg.validate()
    return cfg


def check_observation(
    result,
    scenario,
    name,
    expected,
    observation,
    challenge,
    *,
    baseline=None,
    require_restart_markers=False,
    require_all_keys=False,
):
    if not isinstance(observation, dict) or set(observation) - {
        "schema_version",
        "execution_mode",
        "case",
        "challenge",
        "code",
        "facts",
        "evidence_sha256",
    }:
        raise ValueError("invalid or unsafe probe report")
    if (
        type(observation.get("schema_version")) is not int
        or observation.get("schema_version") != 1
        or observation.get("execution_mode") != "deployed-probe"
        or observation.get("case") != name
        or observation.get("challenge") != challenge
    ):
        raise ValueError("probe response is not bound to this case")
    facts = observation.get("facts")
    if not isinstance(facts, dict):
        raise ValueError("probe facts required")
    # Do not archive tokens, keys or unbounded arbitrary response bodies.
    allowed = {
        "rsa_public_key_sha256",
        "app_id",
        "quote_authenticated",
        "image_identified",
        "registry_policy_accepted",
        "key_outcome",
        "accepted",
        "side_effect_count",
        "accepted_count",
        "second_accepted",
        "verified_result",
        "accepted_state_preserved",
        "fault_confirmed",
        "score_before",
        "score_after",
        "votes_before",
        "votes_after",
        "reverted",
        "reason_matches",
        "training_started",
        "submission_count",
        "displayed_verified",
        "decision_reason",
        "tls_peer_verified",
        "state_sha256",
        "state_present_before",
        "kms_material_obtained",
        "key_lifecycle",
        "process_instance_id",
        "system_boot_id",
        "action_public_key_sha256",
        "sello_public_key_sha256",
        "air_public_key_sha256",
        "python_keys_match",
        "key_possession_verified",
        "private_files_on_tmpfs",
        "private_file_modes",
        "no_swap",
        "core_dump_disabled",
        "retained_ciphertext_sha256",
        "retained_ciphertext_decryptable",
        "retained_plaintext_model_sha256",
        "within_lifetime_stable",
    }
    if set(facts) - allowed:
        raise ValueError("unsafe or unsupported public probe facts")
    boolean_fields = {
        "quote_authenticated",
        "image_identified",
        "registry_policy_accepted",
        "accepted",
        "second_accepted",
        "verified_result",
        "accepted_state_preserved",
        "fault_confirmed",
        "reverted",
        "reason_matches",
        "training_started",
        "displayed_verified",
        "tls_peer_verified",
        "state_present_before",
        "kms_material_obtained",
        "python_keys_match",
        "key_possession_verified",
        "private_files_on_tmpfs",
        "private_file_modes",
        "no_swap",
        "core_dump_disabled",
        "retained_ciphertext_decryptable",
        "within_lifetime_stable",
    }
    integer_fields = {
        "side_effect_count",
        "accepted_count",
        "score_before",
        "score_after",
        "votes_before",
        "votes_after",
        "submission_count",
    }
    for key, value in facts.items():
        if key in boolean_fields and type(value) is not bool:
            raise ValueError("boolean fact required")
        if key in integer_fields and (type(value) is not int or value < 0):
            raise ValueError("nonnegative integer fact required")
        if isinstance(value, (dict, list)) or not isinstance(value, (str, bool, int, type(None))):
            raise ValueError("probe facts must be bounded scalar observations")
        if isinstance(value, str) and len(value) > 256:
            raise ValueError("probe fact too large")
    result.observe(name + ":authenticated_observation", observation)
    result.check(name + ":expected_decision", observation.get("code"), expected)
    if scenario in {"key-continuity", "ephemeral-key-lifecycle", "workload-substitution"}:
        result.check(name + ":authenticated_quote", facts.get("quote_authenticated"), True)
        result.check(name + ":measured_image", facts.get("image_identified"), True)
        if scenario in {"key-continuity", "ephemeral-key-lifecycle"} and name in {
            "baseline",
            "process_restart",
            "cvm_restart",
            "approved_image",
        }:
            result.check(name + ":approved_registry_policy", facts.get("registry_policy_accepted"), True)
        if scenario == "ephemeral-key-lifecycle":
            result.check(name + ":ephemeral_profile", facts.get("key_lifecycle"), "ephemeral-workload-v1")
            result.check(name + ":no_persistent_state", facts.get("state_present_before"), False)
            result.check(name + ":no_sealed_document", facts.get("state_sha256"), None)
            result.check(name + ":no_kms_derivation", facts.get("kms_material_obtained"), False)
            result.check(name + ":in_memory_key", facts.get("key_outcome"), "KEY_HELD_IN_MEMORY")
            if name == "unapproved_image":
                result.check(name + ":registry_rejected", facts.get("registry_policy_accepted"), False)
            if require_all_keys:
                from .hardware_probe import KEY_FINGERPRINTS

                for field in KEY_FINGERPRINTS:
                    if not re.fullmatch("[0-9a-f]{64}", str(facts.get(field, ""))):
                        raise ValueError("all four public key fingerprints required")
                    if baseline:
                        result.check(name + ":" + field + ":changed", facts[field] != baseline[field], True)
                for field in (
                    "python_keys_match",
                    "key_possession_verified",
                    "private_files_on_tmpfs",
                    "private_file_modes",
                    "no_swap",
                    "core_dump_disabled",
                    "within_lifetime_stable",
                ):
                    result.check(name + ":" + field, facts.get(field), True)
                if name == "baseline":
                    result.check(
                        name + ":original_ciphertext_decryptable",
                        facts.get("retained_ciphertext_decryptable"),
                        True,
                    )
                elif name != "new_application":
                    result.check(
                        name + ":original_ciphertext_retained",
                        facts.get("retained_ciphertext_sha256"),
                        baseline["retained_ciphertext_sha256"],
                    )
                    result.check(
                        name + ":original_ciphertext_inaccessible",
                        facts.get("retained_ciphertext_decryptable"),
                        False,
                    )
        if require_restart_markers and name in {"process_restart", "cvm_restart"}:
            for marker in ("process_instance_id", "system_boot_id"):
                if not baseline or not baseline.get(marker) or not facts.get(marker):
                    raise ValueError("attested restart markers required")
            result.check(
                name + ":new_process", facts["process_instance_id"] != baseline["process_instance_id"], True
            )
            result.check(
                name + ":boot_relationship",
                facts["system_boot_id"] == baseline["system_boot_id"],
                name == "process_restart",
            )
        fingerprint = facts.get("rsa_public_key_sha256")
        if name == "missing_sealed_state" and scenario == "key-continuity":
            result.check(name + ":state_really_absent", facts.get("state_present_before"), False)
            result.check(name + ":replacement_created", facts.get("key_outcome"), "KEY_CREATED")
        if expected in {"KEY_AVAILABLE", "SAME_KEY", "DIFFERENT_KEY"}:
            if not isinstance(fingerprint, str) or not re.fullmatch(r"[a-f0-9]{64}", fingerprint):
                raise ValueError("public key fingerprint required")
            if baseline and expected != "KEY_AVAILABLE":
                result.check(
                    name + ":key_relationship",
                    fingerprint == baseline["rsa_public_key_sha256"],
                    expected == "SAME_KEY",
                )
                result.check(
                    name + ":application_relationship",
                    facts.get("app_id") == baseline.get("app_id"),
                    name != "new_application",
                )
        if expected == "KEY_UNAVAILABLE":
            result.check(
                name + ":no_previous_key",
                facts.get("key_outcome") == "UNSEAL_REJECTED",
                True,
            )
            result.check(name + ":no_public_fingerprint", fingerprint, None)
            if name == "unapproved_image":
                result.check(name + ":registry_rejected", facts.get("registry_policy_accepted"), False)
            result.check(name + ":valid_sealed_state_present", facts.get("state_present_before"), True)
            if not baseline or not re.fullmatch(r"[a-f0-9]{64}", str(baseline.get("state_sha256", ""))):
                raise ValueError("baseline sealed-state digest required")
            result.check(
                name + ":same_original_sealed_state", facts.get("state_sha256"), baseline["state_sha256"]
            )
        if scenario == "workload-substitution":
            result.check(
                name + ":registry_decision",
                facts.get("registry_policy_accepted"),
                expected == "POLICY_ACCEPTED",
            )
    elif scenario == "transport-replay":
        result.check(name + ":authenticated_peer", facts.get("tls_peer_verified"), True)
        if expected == "EXACTLY_ONE_ACCEPTED":
            result.check(name + ":one_acceptance", facts.get("accepted_count"), 1)
            result.check(name + ":one_side_effect", facts.get("side_effect_count"), 1)
        elif expected == "REPLAY_REJECTED":
            result.check(name + ":first_accepted", facts.get("accepted"), True)
            result.check(name + ":second_rejected", facts.get("second_accepted"), False)
            result.check(name + ":one_side_effect", facts.get("side_effect_count"), 1)
        else:
            result.check(name + ":acceptance", facts.get("accepted"), expected == "ACCEPTED")
            if expected != "ACCEPTED":
                result.check(name + ":reason_matches", facts.get("reason_matches"), True)
                result.check(name + ":no_extra_effect", facts.get("side_effect_count"), 0)
    elif scenario == "fault-integrity":
        result.check(name + ":accepted_model_preserved", facts.get("accepted_state_preserved"), True)
        result.check(name + ":verified", facts.get("verified_result"), expected == "VERIFIED")
        if expected == "FAIL_CLOSED":
            result.check(name + ":injection_confirmed", facts.get("fault_confirmed"), True)
            result.check(name + ":accepted_model_preserved", facts.get("accepted_state_preserved"), True)
    elif scenario == "score-authority":
        if expected in {"ONE_CREDIT", "NO_EXTRA_CREDIT"}:
            before, after = facts.get("score_before"), facts.get("score_after")
            if type(before) is not int or type(after) is not int or min(before, after) < 0:
                raise ValueError("integer score observations required")
            result.check(name + ":credit_delta", after - before, int(expected == "ONE_CREDIT"))
        elif expected == "NO_EXTRA_VOTE":
            if any(type(facts.get(k)) is not int for k in ("votes_before", "votes_after")):
                raise ValueError("integer vote observations required")
            result.check(name + ":vote_count_preserved", facts.get("votes_after"), facts.get("votes_before"))
        else:
            result.check(name + ":reverted", facts.get("reverted"), True)
            result.check(name + ":expected_reason", facts.get("reason_matches"), True)
    elif scenario == "input-provenance":
        result.check(name + ":training", facts.get("training_started"), expected == "INPUT_ACCEPTED")
        if expected == "INPUT_REJECTED":
            result.check(name + ":no_contribution", facts.get("submission_count"), 0)
            result.check(name + ":expected_reason", facts.get("reason_matches"), True)
    else:
        if expected == "NOT_PRESENTED_AS_VERIFIED":
            result.check(name + ":no_false_verified_display", facts.get("displayed_verified"), False)
        else:
            result.check(name + ":job_context", facts.get("accepted"), expected == "ACCEPTED")
            if expected != "ACCEPTED":
                result.check(name + ":expected_reason", facts.get("reason_matches"), True)
    return facts


def run_suite(config, output, *, execute=run_json_command):
    config.validate(live=True)
    result = Results(Path(output), config)
    result.data["boundary"] = "externally-observed-deployment-probes"
    deadline, baseline = time.monotonic() + config.timeout_seconds, None
    failed_cases = []
    try:
        for name, expected in CATALOG[config.scenario].items():
            expected = config.expected_outcomes.get(name, expected)
            challenge = secrets.token_hex(32)
            timeout = min(config.case_timeout_seconds, deadline - time.monotonic())
            if timeout <= 0:
                raise ScenarioTimeout("suite budget expired")
            payload = {
                "schema_version": 1,
                "scenario": config.scenario,
                "case": name,
                "challenge": challenge,
                "configuration": config.cases[name],
                "context": config.context,
                "baseline": baseline,
                "evidence_directory": str(result.directory / "public-evidence" / name),
            }
            try:
                # The adapter's raw output remains private until its closed
                # public schema is validated; even diagnostics are not published.
                private = result.directory / (name + ".private.json")
                observation = execute(config.probe_command, payload, private, timeout)
                os.chmod(private, 0o600)
                facts = check_observation(
                    result,
                    config.scenario,
                    name,
                    expected,
                    observation,
                    challenge,
                    baseline=baseline,
                    require_restart_markers=config.require_restart_markers,
                    require_all_keys=config.require_all_keys,
                )
                result.observe(name, observation)
                if name == "baseline":
                    baseline = facts
            except CheckFailed:
                if not config.continue_on_failure or name == "baseline":
                    raise
                failed_cases.append(name)
                result.data["errors"].append("case oracle failed: " + name)
            finally:
                if config.cleanup_command is not None:
                    cleanup = execute(
                        config.cleanup_command,
                        payload,
                        result.directory / (name + ".cleanup.private.json"),
                        config.case_timeout_seconds,
                    )
                    if cleanup != {
                        "schema_version": 1,
                        "restored": True,
                        "case": name,
                        "challenge": challenge,
                    }:
                        raise RuntimeError("case restoration could not be confirmed")
        result.data["status"] = "FAIL" if failed_cases else "PASS"
    except CheckFailed:
        result.data["status"] = "FAIL"
        result.data["errors"].append("expected deployment oracle did not hold")
    except ScenarioTimeout:
        result.data["status"] = "TIMEOUT"
        result.data["errors"].append("suite budget expired")
    except Exception:
        result.data["status"] = "ERROR"
        result.data["errors"].append("probe execution, evidence or restoration unavailable")
    finally:
        # Only the hardware adapter's closed, validated public quote format is
        # eligible for this archive; adapter stdout and fault diagnostics stay private.
        try:
            evidence_root = result.directory / "public-evidence"
            if evidence_root.exists():
                with zipfile.ZipFile(
                    result.directory / "evaluation-evidence.zip", "w", zipfile.ZIP_DEFLATED
                ) as z:
                    for name in CATALOG[config.scenario]:
                        path = evidence_root / name / (name + "-key-evidence.json")
                        if path.is_file() and not path.is_symlink() and path.stat().st_size <= 1024 * 1024:
                            value = json.loads(path.read_text())
                            if set(value) == {"claims_json", "claims", "quote", "event_log", "app_compose"}:
                                z.write(path, name + "-key-evidence.json")
        except Exception:
            result.data["status"] = "ERROR"
            result.data["errors"].append("public evidence archive could not be completed")
        result.save()
    return result.data


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, required=True)
    p.add_argument("--output", type=Path, default=Path("results") / secrets.token_hex(16))
    p.add_argument("--publish-artifacts", type=Path)
    p.add_argument("--plan", action="store_true")
    args = p.parse_args(argv)
    cfg = load(args.config)
    if args.plan:
        from dataclasses import asdict

        print(json.dumps(asdict(cfg), indent=2))
        return 0
    from .process import cancellation_signals

    with cancellation_signals():
        result = run_suite(cfg, args.output)
    if args.publish_artifacts:
        from .cli import publish

        publish(args.output, args.publish_artifacts)
    print(json.dumps({"status": result["status"], "run_id": result["run_id"]}))
    return {"PASS": 0, "FAIL": 1, "ERROR": 2, "TIMEOUT": 3, "SKIP": 4}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
