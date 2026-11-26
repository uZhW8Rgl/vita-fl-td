"""Scenario execution and explicit system-level test oracles."""

from __future__ import annotations

import io
import json
import math
import os
import re
import time
import zipfile
from contextlib import ExitStack
from dataclasses import asdict

from eth_abi import encode
from eth_utils import keccak

from .clients import Budget, Chain, Control
from .participation import audit_participation
from .process import run_json_command
from .quorum import QuorumEvidenceError, audit_timeout_quorum
from .results import CheckFailed, Results, ScenarioTimeout


class Runner:
    def __init__(self, config, directory, *, control=None, chain=None):
        config.validate(live=True)
        self.config = config
        self.budget = Budget(config.scenario_timeout_seconds)
        self.control = control or Control(config, self.budget)
        self.chain = chain or Chain(config, self.budget)
        self.results = Results(directory, config)
        self.cleanups = ExitStack()
        self.first_block = None
        self.chain_identity = None
        self.upload_gate = None
        self.fault_scope = None
        self.failed_participant = None

    def wait(self, read, predicate, label):
        while True:
            self.budget.remaining()
            value = read()
            self.results.observe(label, value)
            if predicate(value):
                return value
            self.budget.sleep(self.config.poll_seconds)

    def prepare(self):
        self.control.request("GET", "/health")
        if self.config.reset:
            self.control.request("POST", "/api/training/reset", {})
        state = self.control.status()
        if not state.get("contract_initialized"):
            self.control.request("POST", "/api/control/contracts/initialize", {})
        state = self.control.status()
        if state.get("training_phase") not in {"setup", "initializing"}:
            raise RuntimeError(
                "training is already active or completed; use a dedicated deployment with reset: true"
            )
        self.wait(self.control.status, lambda s: s.get("training_phase") == "setup", "setup")
        self.control.request("POST", "/api/training/config", asdict(self.config.training))
        saved = self.control.request("GET", "/api/training/config")
        for name, value in asdict(self.config.training).items():
            self.results.check(f"saved_{name}", saved.get(name), value)
        if self.config.scenario != "configuration":
            self.chain_identity = self.chain.connect()
            self.results.write("chain.json", self.chain_identity)
            self.first_block = self.chain.rpc("eth_blockNumber", [])

    def arm_upload_gate(self, *, allowed_clients=None):
        from .faults import CommandUploadGate, ControlUploadGate

        settings = dict(self.config.upload_gate)
        journal = self.results.directory / "upload-gate.json"
        if settings.get("kind", "command") == "control":
            gate = ControlUploadGate(self.control, journal, self.results.data["run_id"])
        else:
            gate = CommandUploadGate(
                settings["gate_argv"],
                settings["release_argv"],
                journal,
                context={
                    **settings.get("context", {}),
                    "run_id": self.results.data["run_id"],
                    "worker_count": self.config.training.worker_count,
                    "control_url": self.config.control_url,
                },
                timeout=settings.get("timeout", 30),
            )
        self.upload_gate = gate
        self.cleanups.callback(self.cleanup_upload_gate)
        gate.arm(
            round=1,
            allowed_clients=self.config.allowed_clients if allowed_clients is None else allowed_clients,
        )

    def cleanup_upload_gate(self):
        # A preceding CVM restoration may have consumed minutes. This request
        # has its own fresh budget even when the scenario itself timed out.
        self.budget.deadline = time.monotonic() + self.config.upload_gate.get("timeout", 30)
        self.upload_gate.cleanup()

    def save_upload_gate(self):
        if self.config.upload_gate.get("kind") == "control":
            record = self.upload_gate.status()
            self.results.data["upload_gate"] = record
            self.results.observe("upload_gate", record)
            if self.config.scenario in {"early", "partial", "zero"}:
                allowed = record.get("allowed_participants", [])
                blocked = record.get("blocked_participants", [])
                members = record.get("roster", [])
                aggregator = record.get("observed_aggregator") or record.get("selected_aggregator")
                self.results.check("gate_round", record.get("round"), 1)
                self.results.check("gate_roster_size", len(set(members)), self.config.training.worker_count)
                self.results.check("gate_allowed_count", len(set(allowed)), self.config.allowed_clients)
                self.results.check(
                    "gate_blocked_count",
                    len(set(blocked)),
                    self.config.training.worker_count - 1 - self.config.allowed_clients,
                )
                self.results.check("gate_clients_disjoint", set(allowed).isdisjoint(blocked))
                self.results.check(
                    "gate_all_clients_accounted",
                    sorted(set(allowed) | set(blocked)),
                    sorted(set(members) - {aggregator}),
                )
                self.results.check(
                    "gate_blocking_confirmed_by_receiver",
                    all(
                        type(record.get("blocked_counts", {}).get(account)) is int
                        and record["blocked_counts"][account] > 0
                        for account in blocked
                    ),
                )

    def configuration(self):
        original = self.control.request("GET", "/api/training/config")
        for invalid in (0, -1, True, 604800001):
            self.control.request(
                "POST", "/api/training/config", {"model_submission_deadline_ms": invalid}, expected=400
            )
            self.results.check(
                f"invalid_timeout_{invalid}_unchanged",
                self.control.request("GET", "/api/training/config"),
                original,
            )

    def verify_roster(self, roster, *, label, expected=None):
        """Validate the immutable DeviceRegistry view, not an optional API field."""
        self.results.check(f"{label}_roster_present", isinstance(roster, dict))
        self.results.check(f"{label}_roster_committed", roster.get("committed") is True)
        self.results.check(f"{label}_roster_frozen", roster.get("frozen") is True)
        members = roster.get("roster")
        self.results.check(f"{label}_roster_members_present", isinstance(members, list))
        valid_addresses = all(
            isinstance(address, str)
            and re.fullmatch(r"0x[0-9a-fA-F]{40}", address)
            and int(address[2:], 16) != 0
            for address in members
        )
        self.results.check(f"{label}_roster_addresses_valid", bool(valid_addresses))
        members = [address.lower() for address in members]
        count = self.config.training.worker_count
        self.results.check(f"{label}_roster_size", len(members), count)
        self.results.check(f"{label}_roster_unique", len(set(members)), count)
        for field in ("worker_count", "registered_worker_count"):
            self.results.check(f"{label}_{field}", type(roster.get(field)) is int and roster[field] == count)
        digest = "0x" + keccak(encode(["address[]"], [members])).hex()
        self.results.check(f"{label}_roster_digest", str(roster.get("digest", "")).lower(), digest)
        identity = self.chain_identity or self.chain.connect()
        address = str(roster.get("address", "")).lower()
        self.results.check(f"{label}_roster_registry", address, identity["device_registry"].lower())
        canonical = {
            "address": address,
            "committed": True,
            "frozen": True,
            "digest": digest,
            "worker_count": count,
            "registered_worker_count": count,
            "roster": members,
        }
        if expected is not None:
            self.results.check(f"{label}_roster_unchanged", canonical, expected)
        return canonical

    def verify_attempts(self, state, *, expected_aborts):
        """Attribute the counter to terminal attempts at the snapshot's own block.

        Reading a later counter after reselection can legitimately include the
        replacement's publication. A publication can also increment the
        successful counter before the protocol advances to the next round.
        """
        block = state["block"]
        completed, aborted = [], []
        current = state["round"]
        current_terminal = state["current_completed"] or state["current_aborted"]
        for number in range(current + int(current_terminal)):
            if number == current:
                success, failed = state["current_completed"], state["current_aborted"]
            else:
                success = self.chain.round_flag("roundCompleted", number, block)
                failed = self.chain.round_flag("roundAborted", number, block)
            self.results.check(f"attempt_{number}_one_terminal_state", int(success) + int(failed), 1)
            if success:
                completed.append(number)
            else:
                aborted.append(number)
                self.results.check(
                    f"aborted_round_{number}_unpublished",
                    self.chain.evidence(number, block)["published"],
                    False,
                )
        self.results.check("successful_counter_matches_attempts", state["completed"], len(completed))
        self.results.check("bootstrap_is_a_completed_attempt", 0 in completed)
        self.results.check("only_expected_aborted_attempts", aborted, expected_aborts)
        audit = {"block": block, "completed": completed, "aborted": aborted}
        self.results.data["attempts"] = audit
        self.results.observe("attempt_classification", audit)
        return completed

    def verify_round(self, round_number, *, expected_count=None, block="latest"):
        policy, evidence = self.chain.policy(round_number, block), self.chain.evidence(round_number, block)
        self.results.observe(
            "round_evidence", {"round": round_number, "policy": policy, "evidence": evidence}
        )
        for name, value in (
            ("closed", policy["closed"]),
            ("published", evidence["published"]),
            ("completed", self.chain.round_flag("roundCompleted", round_number, block)),
        ):
            self.results.check(f"round_{round_number}_{name}", value)
        self.results.check(
            f"round_{round_number}_not_aborted",
            self.chain.round_flag("roundAborted", round_number, block),
            False,
        )
        self.results.check(f"round_{round_number}_nonempty", evidence["input_count"] > 0)
        self.results.check(f"round_{round_number}_actual_count", evidence["input_count"], policy["accepted"])
        self.results.check(f"round_{round_number}_input_root", evidence["input_root"], policy["input_root"])
        self.results.check(
            f"round_{round_number}_policy_hash", evidence["policy_hash"], policy["policy_hash"]
        )
        self.results.check(f"round_{round_number}_signed", len(evidence["signature"]) > 2)
        if expected_count is not None:
            self.results.check(
                f"round_{round_number}_expected_count", evidence["input_count"], expected_count
            )

    def training(self):
        scenario = self.config.scenario
        if scenario in {"early", "partial", "zero"}:
            self.arm_upload_gate()
        if scenario == "recovery" and self.config.upload_gate:
            # Prevent publication while the cloud stop operation is in flight.
            self.arm_upload_gate(allowed_clients=self.config.faults.get("minimum_accepted_before_failure", 0))
        self.control.start()
        baseline = self.wait(
            lambda: self.chain.snapshot(1),
            lambda s: s["round"] >= 1 and s["selection_round"] >= 1,
            "bootstrap",
        )
        self.results.check("bootstrap_completed", self.chain.round_flag("roundCompleted", 0))
        self.results.check("bootstrap_not_counted_as_training", baseline["completed"] >= 1)
        roster = self.verify_roster(self.control.status().get("run_roster"), label="initial")
        self.results.write("roster.json", roster)
        if scenario == "recovery":
            self.recovery(baseline, roster)
        elif scenario in {"early", "partial", "zero"}:
            self.collection(scenario)
        final = self.wait(
            self.chain.snapshot,
            lambda s: s["completed"] >= self.config.training.rounds + 1,
            "training_progress",
        )
        self.results.check(
            "exact_successful_round_count", final["completed"], self.config.training.rounds + 1
        )
        completed = self.verify_attempts(
            final, expected_aborts=[1] if scenario in {"recovery", "zero"} else []
        )
        for round_number in completed:
            if round_number != 0:
                self.verify_round(round_number, block=final["block"])
        if self.config.verify_worker_participation:
            try:
                participation = audit_participation(
                    self.chain,
                    self.chain_identity,
                    self.chain.logs(self.first_block, final["block"]),
                    completed_rounds=completed,
                    roster=roster["roster"],
                    block=final["block"],
                    **(
                        {"expected_inactive": [self.failed_participant]}
                        if self.failed_participant and self.config.faults.get("ephemeral_identity", False)
                        else {}
                    ),
                )
            except QuorumEvidenceError as exc:
                self.results.observe("participation_evidence_error", {"reason": str(exc)})
                self.results.check("all_workers_actually_worked", False)
            self.results.data["participation"] = participation
            self.results.observe("worker_participation", participation)
            self.results.check(
                "surviving_workers_actually_worked"
                if self.failed_participant and self.config.faults.get("ephemeral_identity", False)
                else "all_workers_actually_worked",
                True,
            )
            if scenario in {"early", "partial"} and self.config.upload_gate.get("kind") == "control":
                first = next(row for row in participation["rounds"] if row["round"] == 1)
                self.results.check(
                    "gate_exact_allowed_contributors",
                    sorted(first["contributors"]),
                    sorted(self.results.data["upload_gate"]["allowed_participants"]),
                )
        self.verify_roster(self.control.status().get("run_roster"), label="final", expected=roster)
        if scenario == "security":
            self.security()
        elif self.config.verify_inference or scenario in {"inference", "manipulation"}:
            self.inference()

    def collection(self, scenario):
        opened = self.wait(lambda: self.chain.snapshot(1), lambda s: s["policy"]["opened"], "collection")
        deadline = opened["policy"]["deadline"]
        self.results.check(
            "round_client_limit", opened["policy"]["target"], self.config.training.client_limit
        )
        if scenario == "zero":
            until = deadline + self.config.zero_observation_seconds
            deadline_observed = None
            while True:
                state = self.chain.snapshot(1)
                self.results.observe("empty_collection", state)
                self.results.check("empty_round_not_published", state["evidence"]["published"], False)
                self.results.check("empty_round_not_completed", state["target_completed"], False)
                self.results.check("empty_round_has_no_inputs", state["policy"]["accepted"], 0)
                self.results.check("empty_round_not_closed", state["policy"]["closed"], False)
                self.results.check("empty_round_no_success_increment", state["completed"], 1)
                if time.time() >= deadline and deadline_observed is None:
                    deadline_observed = time.perf_counter()
                if time.time() >= until:
                    break
                self.budget.sleep(self.config.poll_seconds)
            observed = deadline_observed
            self.results.observe(
                "empty_deadline_observed",
                {"deadline": deadline, "observation_seconds": self.config.zero_observation_seconds},
            )
            failed = opened["aggregator"].lower()
            state = self.wait(
                lambda: self.chain.snapshot(1), lambda s: s["target_aborted"], "zero_quorum_recovery"
            )
            self.results.data["timings_seconds"]["zero_quorum_after_deadline"] = (
                time.perf_counter() - observed
            )
            self.results.check("zero_round_never_completed", state["target_completed"], False)
            self.results.check("zero_replacement_selected", state["aggregator"].lower() != failed)
            self.record_recovery_quorum(state, failed)
            self.save_upload_gate()
            self.upload_gate.release()
            recovered = self.wait(
                self.chain.snapshot, lambda s: s["completed"] >= 2, "zero_recovered_publication"
            )
            self.results.data["timings_seconds"]["zero_recovery_after_deadline"] = (
                time.perf_counter() - observed
            )
            self.verify_attempts(recovered, expected_aborts=[1])
            return
        # Timestamp the first observation of closure. Partial timing is further
        # checked against the closure transaction's block timestamp below.
        closed = self.wait(
            lambda: self.chain.snapshot(1),
            lambda s: s["policy"]["closed"] or s["target_aborted"],
            "collection",
        )
        self.results.check("collection_round_not_aborted", closed["target_aborted"], False)
        self.results.check("closed_input_count", closed["policy"]["accepted"], self.config.allowed_clients)
        if scenario == "early":
            self.results.check("observed_close_before_deadline", time.time() < deadline)
        else:
            # Chain event timestamp is an independent oracle, not the timer
            # implementation. It must be sampled on a normally synchronised node.
            topic = __import__("eth_utils").keccak(
                text="RoundAggregationInputsClosed(uint256,uint32,bytes32)"
            )
            events = self.chain.logs(self.first_block, closed["block"])
            matches = [
                e
                for e in events
                if e.get("topics", [None])[0] == "0x" + topic.hex() and int(e["topics"][1], 16) == 1
            ]
            self.results.check("closure_event_present", bool(matches))
            block = self.chain.rpc("eth_getBlockByNumber", [matches[-1]["blockNumber"], False])
            self.results.check("partial_closure_not_before_deadline", int(block["timestamp"], 16) >= deadline)
        self.wait(lambda: self.chain.snapshot(1), lambda s: s["target_completed"], "partial_publication")
        self.verify_round(1, expected_count=self.config.allowed_clients)
        self.save_upload_gate()
        self.upload_gate.release()

    def record_recovery_quorum(self, state, failed_aggregator):
        """Require every unique vote and the atomic threshold/abort/reselection."""
        identity = self.chain_identity or self.chain.connect()
        events = self.chain.logs(self.first_block, state["block"])
        roster = self.control.status()["run_roster"]["roster"]
        try:
            record = audit_timeout_quorum(
                self.chain,
                identity,
                events,
                round_number=1,
                failed_aggregator=failed_aggregator,
                roster=roster,
                block=state["block"],
            )
        except QuorumEvidenceError as exc:
            self.results.observe("quorum_evidence_error", {"reason": str(exc)})
            self.results.check("recovery_quorum_event_proven", False)
        self.results.check("recovery_quorum_event_proven", True)
        self.results.data["recovery_quorum"] = record
        self.results.observe("recovery_quorum", record)

    def recovery(self, baseline, roster):
        from .faults import (
            CommandFaultController,
            DockerPauseController,
            PhalaFaultController,
            activated_fault,
        )

        if baseline["round"] != 1 or baseline["policy"]["closed"] or baseline["target_completed"]:
            raise RuntimeError(
                "missed the first-round fault-injection window; no recovery trial was performed"
            )
        roster = self.verify_roster(roster, label="recovery_initial")
        account = baseline["aggregator"].lower()
        self.results.check("selected_aggregator_in_run_roster", account in roster["roster"])
        settings = self.config.faults
        minimum = settings.get("minimum_accepted_before_failure", 0)
        input_before = None
        if minimum:
            input_before = self.wait(
                lambda: self.chain.snapshot(1),
                lambda state: state["policy"]["accepted"] >= minimum,
                "recovery_accepted_inputs",
            )
            self.results.check("inputs_accepted_before_failure", input_before["policy"]["accepted"], minimum)
            self.results.check("accepted_input_attempt_still_open", input_before["policy"]["closed"], False)
            self.results.write("failed-round-inputs-before.json", input_before)
        kind = settings.get("kind")

        def permitted_targets(target):
            allowed = settings.get("target_allowlist", [target])
            self.results.check("fault_target_allowlisted", target in allowed)
            return allowed

        if kind == "phala":
            workers = self.control.request("GET", "/api/phala/workers")["workers"]
            # The ledger order reflects admission. Deployment slots come from
            # the Control API and are bound through the participant address.
            self.results.check(
                "phala_deployed_roster_matches_chain",
                sorted(worker["account_address"].lower() for worker in workers),
                sorted(roster["roster"]),
            )
            selected = [w for w in workers if w["account_address"].lower() == account]
            if len(selected) != 1:
                raise RuntimeError("aggregator does not map to exactly one deployed worker")
            selected_worker = selected[0]
            slot = selected_worker.get("slot")
            self.results.check(
                "phala_selected_worker_slot",
                type(slot) is int
                and 0 <= slot < len(workers)
                and sum(worker.get("slot") == slot for worker in workers) == 1,
            )
            self.results.check("phala_selected_worker_name", selected_worker.get("worker"), f"worker{slot}")
            target = selected_worker["primary_cvm_id"]
            self.results.check(
                "phala_selected_cvm_unique",
                sum(worker.get("primary_cvm_id") == target for worker in workers),
                1,
            )
            token = os.environ.get(settings.get("api_key_env", "PHALA_CLOUD_API_KEY"), "")
            controller = PhalaFaultController(
                token,
                permitted_targets(target),
                transition_timeout=min(settings.get("transition_timeout", 180), self.budget.remaining()),
                timeout=settings.get("timeout", 30),
                poll_interval=settings.get("poll_interval", 1),
                **{key: settings[key] for key in ("api_prefix", "api_version") if key in settings},
            )
        else:
            target = settings.get("targets", {}).get(account)
            if not target:
                raise RuntimeError("faults.targets has no explicit target for the selected aggregator")
            if kind == "docker":
                controller = DockerPauseController(
                    permitted_targets(target),
                    docker_argv=settings.get("docker_argv", ["docker"]),
                    timeout=settings.get("timeout", 30),
                )
            elif kind == "command":
                controller = CommandFaultController(
                    settings["pause_argv"],
                    settings["resume_argv"],
                    settings["inspect_argv"],
                    target_allowlist=permitted_targets(target),
                    timeout=settings.get("timeout", 30),
                )
            else:
                raise ValueError("faults.kind must be phala, docker or command")
        self.fault_scope = ExitStack()
        self.cleanups.callback(self.fault_scope.close)
        self.fault_scope.enter_context(
            activated_fault(controller, target, self.results.directory / "worker-fault.json")
        )
        stopped = time.perf_counter()
        self.failed_participant = account
        self.results.observe("fault_confirmed", {"target": target, "aggregator": account, "round": 1})
        # Stop operations can take time; reject a run that actually stopped the
        # aggregator only after it had already completed its work.
        state = self.chain.snapshot(1)
        self.results.check("fault_before_round_completion", state["target_completed"], False)
        self.results.check("fault_targets_current_aggregator", state["aggregator"].lower(), account)
        self.results.check("fault_targets_selected_round", state["selection_round"], 1)
        self.results.check("fault_before_round_abort", state["target_aborted"], False)
        old_model = baseline["model"]
        while True:
            state = self.chain.snapshot(1)
            self.results.observe("recovery", state)
            self.results.check("failed_round_never_completed", state["target_completed"], False)
            if state["aggregator"].lower() != account:
                break
            self.results.check("last_model_preserved_before_reselection", state["model"], old_model)
            self.budget.sleep(self.config.poll_seconds)
        self.results.data["timings_seconds"]["aggregator_reselection"] = time.perf_counter() - stopped
        self.results.check("failed_round_aborted", state["target_aborted"])
        if input_before is not None:
            for key in ("accepted", "input_root", "policy_hash"):
                self.results.check(
                    "aborted_round_preserves_" + key, state["policy"][key], input_before["policy"][key]
                )
            self.results.write("failed-round-inputs-after.json", state)
        self.verify_attempts(state, expected_aborts=[1])
        self.record_recovery_quorum(state, account)
        if settings.get("verify_former_authority", False):
            from .recovery_authority import audit_former_aggregator

            authority = audit_former_aggregator(
                self.chain,
                self.chain_identity,
                failed=account,
                replacement=self.results.data["recovery_quorum"]["new_aggregator"],
                block=hex(self.results.data["recovery_quorum"]["block_number"]),
            )
            self.results.data["former_aggregator_authority"] = authority
            self.results.observe("former_aggregator_authority", authority)
            for check in authority["checks"]:
                self.results.check("former_aggregator_" + check["name"], check["passed"], True)
        if self.upload_gate is not None:
            self.save_upload_gate()
            self.upload_gate.release()
        recovered = self.wait(self.chain.snapshot, lambda s: s["completed"] >= 2, "recovered_publication")
        self.results.data["timings_seconds"]["recovery_publication"] = time.perf_counter() - stopped
        self.results.check("new_aggregator_published", recovered["completed"] > 1)
        self.verify_attempts(recovered, expected_aborts=[1])
        # Ephemeral identities cannot rejoin the frozen roster after a restart.
        # Keep the failed workload stopped through the progress measurement;
        # cleanup resumes the VM only after evidence collection.
        if not settings.get("ephemeral_identity", False):
            self.fault_scope.close()
        # Provider RUNNING is not application/model readiness. VITA's /healthz
        # deliberately avoids loading the model; the authenticated model-fetch
        # inside verified inference is the first real readiness check. Keep its
        # failures visible rather than retrying arbitrary verifier exceptions.
        self.results.data["restoration"] = {
            "provider_running_confirmed": not settings.get("ephemeral_identity", False),
            "participant_identity_restoration_expected": not settings.get("ephemeral_identity", False),
            "application_readiness": "not independently checked",
            "system_inference_readiness": "pending" if self.config.verify_inference else "not checked",
        }
        self.verify_roster(self.control.status().get("run_roster"), label="recovery_final", expected=roster)

    def security(self):
        from .security_bridge import REQUIRED_CHECKS

        finalized = self.chain.finalized()
        seconds = min(self.config.security.get("timeout_seconds", 600), self.budget.remaining())
        payload = {
            "output_directory": str(self.results.directory),
            "timeout_seconds": seconds,
            "control_url": self.config.control_url,
            "rpc_url": self.config.rpc_url,
            "admin_token_env": self.config.admin_token_env,
            "expected_image_digest": self.config.inference["expected_image_digest"],
            "expected_system": self.chain_identity,
            "expected_model": finalized,
        }
        report = run_json_command(
            self.config.security["command"], payload, self.results.directory / "security.json", seconds
        )
        checks = report.get("checks")
        self.results.check("security_checks_are_list", isinstance(checks, list))
        self.results.data["security_checks"] = checks
        self.results.data["security_coverage_gaps"] = report.get("coverage_gaps", [])
        if report.get("status") == "ERROR":
            stage = (report.get("error") or {}).get("stage", "unknown")
            raise RuntimeError(f"External security probe unavailable ({stage})")
        self.results.check(
            "complete_security_probe_matrix", [c.get("name") for c in checks], list(REQUIRED_CHECKS)
        )
        self.results.check("security_execution_mode", report.get("execution_mode"), "cloud-agent-security")
        self.results.check("security_completed", report.get("stage"), "security-probes-completed")
        for check in checks:
            self.results.check("security_" + check["name"], check.get("passed"), True)
        self.results.check("security_verified", report.get("ok"), True)
        self.results.check("security_status", report.get("status"), "PASS")
        inference = report.get("inference") or {}
        self.results.write("inference.json", inference)
        self.results.check("security_positive_inference", inference.get("ok"), True)
        self.results.check(
            "security_positive_inference_logged", inference.get("stage"), "verified-and-transparency-logged"
        )
        verification, provenance = (
            inference.get("verification") or {},
            inference.get("model_provenance") or {},
        )
        self.results.check(
            "security_final_model_version",
            verification.get("model_version"),
            f"round-{finalized['model_round']}",
        )
        self.results.check("security_final_model_cid", provenance.get("model_cid"), finalized["model"])
        self.results.check("security_final_model_round", provenance.get("round"), finalized["model_round"])
        self.results.check(
            "security_final_model_chain", provenance.get("chain_id"), self.chain_identity["chain_id"]
        )
        self.results.check(
            "security_final_model_contract",
            str(provenance.get("gm_storage", "")).lower(),
            self.chain_identity["gm_storage"].lower(),
        )
        self.results.check("security_real_quote_verified", verification.get("dcap_collateral_verified"), True)
        self.results.data["agent"] = {
            "execution_mode": "cloud-agent",
            "session_id": report.get("agent_session_id"),
            "url": inference.get("agent_url"),
        }
        self.record_transparency_audit(inference)
        self.results.observe("security_probes", report)

    def record_transparency_audit(self, inference):
        audit = inference.get("transparency_audit")
        required = self.config.inference.get("transparency_audit", False)
        if audit is None and not required:
            return
        self.results.check("independent_transparency_audit_present", isinstance(audit, dict))
        self.results.data["transparency_audit"] = audit
        self.results.check("independent_transparency_audit_pass", audit.get("status"), "PASS")
        self.results.check("independent_transparency_audit_verified", audit.get("ok"), True)
        checks = audit.get("checks", [])
        self.results.check("independent_transparency_checks_present", isinstance(checks, list))
        names = [check.get("name", "") for check in checks]
        self.results.check("independent_transparency_checks_unique", len(set(names)), len(names))
        for prefix, count in (("scitt:", 10), ("air-tdx", 1), ("session:", 3), ("sello:", 3)):
            self.results.check(
                "independent_transparency_count_" + prefix,
                sum(name.startswith(prefix) for name in names),
                count,
            )
        for check in checks:
            self.results.check(
                "independent_" + check["name"], check.get("passed") is True and check.get("status") == "PASS"
            )

    def inference(self):
        finalized = self.chain.finalized()
        settings = self.config.inference
        payload = {
            "output_directory": str(self.results.directory),
            "index": settings.get("index", None if settings.get("mode") == "cloud-agent" else 0),
            "endpoint": settings.get("endpoint"),
            "expected_image_digest": settings.get("expected_image_digest"),
            "timeout_seconds": min(settings.get("timeout_seconds", 120), self.budget.remaining()),
            "manipulation": self.config.scenario == "manipulation",
            "rpc_url": self.config.rpc_url,
            "expected_system": self.chain_identity or self.chain.connect(),
            "expected_model": finalized,
        }
        command_timeout = min(settings.get("timeout", self.budget.remaining()), self.budget.remaining())
        if settings.get("mode") == "cloud-agent":
            # HTTP socket timeouts alone cannot bound a slowly streaming response.
            # The process supervisor enforces the complete cloud-workflow deadline.
            command_timeout = min(command_timeout, payload["timeout_seconds"])
        inference = run_json_command(
            settings["command"],
            payload,
            self.results.directory / "inference.json",
            command_timeout,
            cwd=settings.get("workdir"),
        )
        self.record_transparency_audit(inference)
        if settings.get("mode") == "cloud-agent":
            self.results.check(
                "inference_executed_by_cloud_agent", inference.get("execution_mode"), "cloud-agent"
            )
            self.results.data["agent"] = {
                "execution_mode": "cloud-agent",
                "session_id": inference.get("agent_session_id"),
                "url": inference.get("agent_url"),
            }
        verification = inference.get("verification") or {}
        mutation_checks = inference.get("mutation_checks", [])
        self.results.check("inference_mutation_checks_is_list", isinstance(mutation_checks, list))
        self.results.data["mutation_checks"] = mutation_checks
        for name, value, divisor in (
            ("inference_total", inference.get("total_seconds"), 1),
            ("inference_model_execution", verification.get("duration_microseconds"), 1_000_000),
        ):
            if type(value) in (int, float) and math.isfinite(value) and value >= 0:
                self.results.data["timings_seconds"][name] = value / divisor
        self.results.check("inference_verified", inference.get("ok"), True)
        self.results.check(
            "inference_transparency_registered", inference.get("stage"), "verified-and-transparency-logged"
        )
        verification = inference.get("verification") or {}
        self.results.check(
            "inference_uses_finalized_model_round",
            verification.get("model_version"),
            f"round-{finalized['model_round']}",
        )
        provenance = inference.get("model_provenance") or {}
        self.results.check("inference_model_cid", provenance.get("model_cid"), finalized["model"])
        self.results.check("inference_model_round", provenance.get("round"), finalized["model_round"])
        identity = self.chain_identity or self.chain.connect()
        self.results.check("inference_chain", provenance.get("chain_id"), identity["chain_id"])
        self.results.check(
            "inference_contract",
            str(provenance.get("gm_storage", "")).lower(),
            identity["gm_storage"].lower(),
        )
        if settings.get("require_dcap", True):
            self.results.check(
                "real_quote_collateral_verified", verification.get("dcap_collateral_verified"), True
            )
        if self.config.scenario == "manipulation":
            cases = inference.get("mutation_checks", [])
            self.results.check(
                "complete_manipulation_matrix",
                [c.get("name") for c in cases],
                (
                    [
                        "unmodified",
                        "changed_response",
                        "changed_request",
                        "changed_event_log",
                        "changed_compose",
                        "changed_session",
                        "unmodified_after",
                    ]
                    if settings.get("mode") == "cloud-agent"
                    else [
                        "unmodified",
                        "changed_response",
                        "changed_request",
                        "wrong_image",
                        "changed_event_log",
                    ]
                ),
            )
            for case in cases:
                self.results.check(case["name"], case.get("passed"), True)
            self.results.data["boundary"] = (
                "deployed-agent-verifier"
                if settings.get("mode") == "cloud-agent"
                else "live-evidence-verifier"
            )
        if "restoration" in self.results.data:
            self.results.data["restoration"]["system_inference_readiness"] = "verified inference succeeded"

    def run(self):
        try:
            if (
                self.config.scenario in {"inference", "manipulation"}
                and not self.config.train_before_inference
            ):
                self.chain_identity = self.chain.connect()
                self.results.write("chain.json", self.chain_identity)
                self.first_block = self.chain.rpc("eth_blockNumber", [])
                self.inference()
            else:
                self.prepare()
                if self.config.scenario == "configuration":
                    self.configuration()
                else:
                    self.training()
            self.results.data["status"] = "PASS"
        except CheckFailed as exc:
            self.results.data["status"] = "FAIL"
            self.results.data["errors"].append(str(exc))
        except ScenarioTimeout as exc:
            self.results.data["status"] = "TIMEOUT"
            self.results.data["errors"].append(str(exc))
        except (Exception, KeyboardInterrupt) as exc:
            self.results.data["status"] = "ERROR"
            self.results.data["errors"].append(f"{type(exc).__name__}: {exc}")
        finally:
            # Cleanup has its own bounded adapter timeouts, independent of an
            # exhausted scenario budget, and is attempted even after SIGTERM.
            self.budget.deadline = time.monotonic() + 30
            try:
                self.cleanups.close()
            except Exception as exc:
                self.results.data["status"] = "ERROR"
                self.results.data["errors"].append(f"cleanup failed: {exc}")
            self.budget.deadline = time.monotonic() + 30

            def artifact_error(name, exc):
                self.results.data["measurement_errors"].append(
                    f"{name} artifact collection failed: {type(exc).__name__}"
                )
                if self.results.data["status"] == "PASS":
                    self.results.data["status"] = "ERROR"

            audit_path = self.results.directory / "transparency-audit.json"
            if audit_path.is_file():
                try:
                    self.results.data["transparency_audit"] = json.loads(audit_path.read_text())
                except (OSError, ValueError) as exc:
                    artifact_error("transparency-audit", exc)
            if self.first_block is not None:
                try:
                    self.results.write("chain-events.json", self.chain.logs(self.first_block))
                except Exception as exc:
                    artifact_error("chain-events", exc)
            try:
                archive = self.control.request("GET", "/api/observability/export", raw=True)
                if not zipfile.is_zipfile(io.BytesIO(archive)):
                    raise ValueError("observability export is not a ZIP archive")
                (self.results.directory / "observability.zip").write_bytes(archive)
            except Exception as exc:
                artifact_error("observability", exc)
            finally:
                self.results.save()
                self.control.close()
                self.chain.close()
        return self.results.data
