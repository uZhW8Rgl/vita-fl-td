"""System-test oracle regressions using explicit backend histories, never live workers."""

import copy
import io
import json
import time
import zipfile
from dataclasses import asdict
from types import SimpleNamespace

import pytest
from eth_utils import keccak

import vita_fl_td.faults as faults
import vita_fl_td.runner as runner_module
from vita_fl_td.config import Config, Training
from vita_fl_td.results import CheckFailed, ScenarioTimeout
from vita_fl_td.runner import Runner

GM = "0x" + "11" * 20
AGGREGATOR = "0x" + "44" * 20
REPLACEMENT = "0x" + "55" * 20
ROOT = "0x" + "aa" * 32
POLICY_HASH = "0x" + "bb" * 32
MEMBERS = [AGGREGATOR, REPLACEMENT, *("0x" + byte * 20 for byte in ("77", "88", "99", "aa"))]
# Solidity keccak256(abi.encode(address[])): offset, length, then padded addresses.
ROSTER_BYTES = (
    (32).to_bytes(32, "big")
    + (6).to_bytes(32, "big")
    + b"".join(bytes.fromhex(address[2:]).rjust(32, b"\0") for address in MEMBERS)
)
ROSTER = {
    "address": "0x" + "66" * 20,
    "committed": True,
    "frozen": True,
    "digest": "0x" + keccak(ROSTER_BYTES).hex(),
    "worker_count": 6,
    "registered_worker_count": 6,
    "roster": MEMBERS,
}


def observation_archive():
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("events.json", "[]")
    return output.getvalue()


def policy(*, accepted=5, closed=True, deadline=100):
    return {
        "opened": True,
        "closed": closed,
        "opened_at": deadline - 45,
        "deadline": deadline,
        "target": 5,
        "accepted": accepted,
        "input_root": ROOT,
        "policy_hash": POLICY_HASH,
        "algorithm": "0x" + "01" * 32,
    }


def evidence(*, count=5, published=True):
    return {
        "published": published,
        "input_count": count,
        "input_root": ROOT,
        "policy_hash": POLICY_HASH,
        "signature": "0x" + "ab" * 65,
        "aggregator": AGGREGATOR,
        "output_model_hash": "0x" + "03" * 32,
    }


def snapshot(
    *,
    round_number=1,
    completed=1,
    accepted=0,
    closed=False,
    target_completed=False,
    target_aborted=False,
    current_completed=False,
    current_aborted=False,
    aggregator=AGGREGATOR,
    deadline=100,
):
    return {
        "block": "0x2a",
        "round": round_number,
        "completed": completed,
        "aggregator": aggregator,
        "selection_round": round_number,
        "model": "bootstrap-model" if completed == 1 else "trained-model",
        "target_round": 1,
        "policy": policy(accepted=accepted, closed=closed, deadline=deadline),
        "evidence": evidence(count=accepted, published=target_completed),
        "target_completed": target_completed,
        "target_aborted": target_aborted,
        "current_completed": current_completed,
        "current_aborted": current_aborted,
    }


class API:
    def __init__(self, config):
        self.saved = asdict(config.training)
        self.started = self.closed = False
        self.export_error = False
        self.export_body = observation_archive()
        self.roster = copy.deepcopy(ROSTER)
        self.workers = []
        self.requests = []

    def request(self, method, path, payload=None, *, expected=200, raw=False):
        self.requests.append((method, path, payload))
        if path == "/api/observability/export":
            assert raw
            if self.export_error:
                raise RuntimeError("export unavailable")
            return self.export_body
        if path == "/api/phala/workers":
            return {"workers": copy.deepcopy(self.workers)}
        if path == "/api/training/config":
            if method == "POST":
                self.saved.update(payload)
            return copy.deepcopy(self.saved)
        if path in {"/health", "/api/training/reset", "/api/control/contracts/initialize"}:
            return {}
        raise AssertionError(f"unexpected API call {method} {path}")

    def status(self):
        return {
            "contract_initialized": True,
            "training_phase": "setup",
            "run_roster": copy.deepcopy(self.roster),
        }

    def start(self):
        self.started = True

    def close(self):
        self.closed = True


def quorum_event(
    *,
    round_number=1,
    failed_aggregator=AGGREGATOR,
    count=3,
    required=3,
    reporter=REPLACEMENT,
    block_number=41,
    transaction_hash="0x" + "cc" * 32,
):
    # Independent Solidity log encoding: three indexed words and two data words.
    return {
        "address": "0x" + "33" * 20,
        "blockNumber": hex(block_number),
        "transactionIndex": "0x0",
        "logIndex": "0x0",
        "transactionHash": transaction_hash,
        "topics": [
            "0x" + keccak(text="AggregatorTimeoutReported(uint256,address,address,uint256,uint256)").hex(),
            "0x" + round_number.to_bytes(32, "big").hex(),
            "0x" + bytes.fromhex(reporter[2:]).rjust(32, b"\0").hex(),
            "0x" + bytes.fromhex(failed_aggregator[2:]).rjust(32, b"\0").hex(),
        ],
        "data": "0x" + (count.to_bytes(32, "big") + required.to_bytes(32, "big")).hex(),
    }


def complete_quorum_events():
    votes = [
        quorum_event(
            count=count,
            reporter=MEMBERS[count],
            block_number=38 + count,
            transaction_hash="0x" + ("cc" if count == 3 else f"{count:02x}") * 32,
        )
        for count in range(1, 4)
    ]

    def word(value):
        return "0x" + (int(value, 16) if isinstance(value, str) else value).to_bytes(32, "big").hex()

    transition = {
        key: votes[-1][key] for key in ("address", "blockNumber", "transactionIndex", "transactionHash")
    }
    return votes + [
        {
            **transition,
            "logIndex": "0x1",
            "data": "0x",
            "topics": [
                "0x" + keccak(text="RoundAborted(uint256,address,address)").hex(),
                word(1),
                word(AGGREGATOR),
                word(REPLACEMENT),
            ],
        },
        {
            **transition,
            "logIndex": "0x2",
            "data": word(100),
            "topics": [
                "0x" + keccak(text="AggregatorSelected(address,address,uint256,uint256)").hex(),
                word(AGGREGATOR),
                word(REPLACEMENT),
                word(2),
            ],
        },
    ]


class Ledger:
    def __init__(self, states, *, completed_rounds=(0, 1, 2), aborted_rounds=()):
        self.states = list(states)
        self.last = self.states[-1]
        self.completed_rounds = set(completed_rounds)
        self.aborted_rounds = set(aborted_rounds)
        self.policies = {}
        self.evidences = {}
        self.reads = []
        self.flag_reads = []
        self.closed = False
        self.closure_timestamp = 100
        self.quorum_events = None

    def connect(self):
        return {
            "chain_id": 31337,
            "gm_storage": GM,
            "aggregation_policy": "0x" + "22" * 20,
            "device_registry": "0x" + "66" * 20,
            "aggregator_selection": "0x" + "33" * 20,
        }

    def call(self, address, signature, output_types, args=(), input_types=(), block="latest"):
        snapshots = {
            "timeoutEligibleReporterCount(uint256,address)": 5,
            "timeoutRequiredReportCount(uint256,address)": 3,
            "timeoutReportThresholdPercent()": 60,
            "timeoutReportCount(uint256,address)": 3,
        }
        if signature in snapshots:
            return [snapshots[signature]]
        if signature in {
            "timeoutReported(uint256,address,address)",
            "timeoutReporterEligible(uint256,address,address)",
        }:
            return [args[-1] in MEMBERS and args[-1] != AGGREGATOR]
        if signature == "getCurrentAggregator()":
            assert int(block, 16) < 41
            return [AGGREGATOR]
        if signature == "roundAborted(uint256)":
            return [int(block, 16) >= 41 and args[0] in self.aborted_rounds]
        if signature == "roundCompleted(uint256)":
            return [args[0] in self.completed_rounds]
        raise AssertionError(f"unexpected quorum call {signature}")

    def rpc(self, method, args):
        if method == "eth_blockNumber":
            return "0x20"
        if method == "eth_getBlockByNumber":
            return {"timestamp": hex(self.closure_timestamp)}
        raise AssertionError(f"unexpected RPC call {method}")

    def snapshot(self, target_round=None):
        self.reads.append(target_round)
        if self.states:
            self.last = self.states.pop(0)
        return copy.deepcopy(self.last)

    def policy(self, round_number, block="latest"):
        return copy.deepcopy(self.policies.get(round_number, policy()))

    def evidence(self, round_number, block="latest"):
        return copy.deepcopy(
            self.evidences.get(
                round_number,
                evidence(count=0, published=False) if round_number in self.aborted_rounds else evidence(),
            )
        )

    def round_flag(self, name, round_number, block="latest"):
        self.flag_reads.append((name, round_number, block))
        rounds = self.completed_rounds if name == "roundCompleted" else self.aborted_rounds
        return round_number in rounds

    def finalized(self):
        return {"model_round": 3, "model": "trained-model", "aggregator": AGGREGATOR}

    def logs(self, from_block, to_block="latest"):
        recovery_events = self.quorum_events
        if recovery_events is None:
            recovery_events = complete_quorum_events() if 1 in self.aborted_rounds else []
        return list(recovery_events) + [
            {
                "address": "0x" + "22" * 20,
                "blockNumber": "0x2a",
                "topics": [
                    "0x" + keccak(text="RoundAggregationInputsClosed(uint256,uint32,bytes32)").hex(),
                    "0x" + (1).to_bytes(32, "big").hex(),
                ],
                "data": "0x",
            }
        ]

    def close(self):
        self.closed = True


class Clock:
    def __init__(self, now=101, duration=30):
        self.now = now
        self.left = duration

    def remaining(self):
        if self.left <= 0:
            raise ScenarioTimeout("fixture scenario deadline exceeded")
        return self.left

    def sleep(self, duration):
        self.now += duration
        self.left -= duration
        self.remaining()


@pytest.fixture
def make_runner(tmp_path, monkeypatch):
    # These tests inject every backend and never execute a configured program.
    # Real executable preflight is covered separately by CLI/config tests.
    monkeypatch.setattr("shutil.which", lambda program, **kwargs: "/fixture/bin/" + program)
    counter = 0

    def build(*, states=None, scenario="normal", **options):
        nonlocal counter
        counter += 1
        defaults = {
            "gm_storage_address": GM,
            "training": Training(rounds=2),
            "verify_inference": False,
            "poll_seconds": 1,
        }
        if scenario in {"early", "partial", "zero"}:
            defaults["upload_gate"] = {"gate_argv": ["test-gate"], "release_argv": ["test-release"]}
            defaults["allowed_clients"] = {"early": 5, "partial": 2, "zero": 0}[scenario]
        if scenario == "recovery":
            defaults["faults"] = {"kind": "docker", "targets": {AGGREGATOR: "worker-1"}}
        defaults.update(options)
        config = Config(scenario=scenario, **defaults)
        api = API(config)
        ledger = Ledger(states or [snapshot(), snapshot(round_number=3, completed=3)])
        runner = Runner(config, tmp_path / str(counter), control=api, chain=ledger)
        runner.first_block = "0x20"
        return runner, api, ledger

    return build


def set_clock(monkeypatch, runner, clock):
    runner.budget = clock
    monkeypatch.setattr(
        runner_module,
        "time",
        SimpleNamespace(time=lambda: clock.now, monotonic=time.monotonic, perf_counter=time.perf_counter),
    )


def test_normal_counts_only_finalized_training_rounds_and_writes_artifacts(make_runner):
    runner, api, ledger = make_runner()
    result = runner.run()
    assert result["status"] == "PASS"
    assert api.started and api.closed and ledger.closed
    assert json.loads((runner.results.directory / "result.json").read_text())["status"] == "PASS"
    assert (runner.results.directory / "observability.zip").read_bytes() == api.export_body
    assert (runner.results.directory / "chain-events.json").is_file()
    checked = {check["name"] for check in result["checks"]}
    assert "round_1_actual_count" in checked
    assert "round_2_input_root" in checked


@pytest.mark.parametrize(
    "field, value",
    [
        ("input_count", 4),
        ("input_root", "0x" + "00" * 32),
        ("policy_hash", "0x" + "00" * 32),
        ("signature", "0x"),
    ],
)
def test_publication_must_match_closed_input_set(make_runner, field, value):
    runner, _, ledger = make_runner()
    ledger.evidences[1] = {**evidence(), field: value}
    result = runner.run()
    assert result["status"] == "FAIL"
    assert result["errors"]


def test_aborted_attempt_does_not_replace_a_successful_training_round(make_runner, monkeypatch):
    runner, _, ledger = make_runner(states=[snapshot(), snapshot(round_number=4, completed=2)])
    ledger.completed_rounds = {0, 2}
    ledger.aborted_rounds = {1}
    set_clock(monkeypatch, runner, Clock(duration=2))
    result = runner.run()
    assert result["status"] == "TIMEOUT"  # rounds=2 still requires bootstrap + 2 successes
    assert not any(check["name"] == "exact_successful_round_count" for check in result["checks"])


def test_more_successes_than_requested_cannot_pass(make_runner):
    runner, _, _ = make_runner(states=[snapshot(), snapshot(round_number=5, completed=5)])
    assert runner.run()["status"] == "FAIL"


@pytest.mark.parametrize("closure_time, expected", [(100, "pass"), (99, "fail")])
def test_partial_publication_uses_real_partial_count_and_deadline_evidence(
    make_runner, monkeypatch, closure_time, expected
):
    states = [
        snapshot(accepted=2),
        snapshot(accepted=2, closed=True),
        snapshot(accepted=2, closed=True, target_completed=True),
    ]
    runner, _, ledger = make_runner(scenario="partial", states=states)
    ledger.closure_timestamp = closure_time
    ledger.policies[1] = policy(accepted=2)
    ledger.evidences[1] = evidence(count=2)
    runner.first_block = "0x20"
    released = []
    runner.upload_gate = SimpleNamespace(release=lambda: released.append(True))
    set_clock(monkeypatch, runner, Clock())
    if expected == "fail":
        with pytest.raises(CheckFailed):
            runner.collection("partial")
    else:
        runner.collection("partial")
        assert released == [True]
        assert any(
            check["name"] == "round_1_expected_count" and check["actual"] == 2
            for check in runner.results.data["checks"]
        )


def test_upload_gate_receipt_cannot_hide_the_wrong_actual_count(make_runner, monkeypatch):
    runner, _, _ = make_runner(scenario="partial", states=[snapshot(accepted=3, closed=True)])
    set_clock(monkeypatch, runner, Clock())
    with pytest.raises(CheckFailed, match="closed_input_count"):
        runner.collection("partial")


def test_zero_scenario_rejects_an_unexpected_model_contribution(make_runner, monkeypatch):
    runner, _, _ = make_runner(scenario="zero", states=[snapshot(), snapshot(accepted=1)])
    set_clock(monkeypatch, runner, Clock(now=99))
    with pytest.raises(CheckFailed, match="empty_round_has_no_inputs"):
        runner.collection("zero")


def test_zero_cannot_pass_without_an_observation_after_an_already_expired_window(make_runner, monkeypatch):
    runner, _, _ = make_runner(scenario="zero", states=[snapshot(accepted=1)])
    set_clock(monkeypatch, runner, Clock(now=200))
    with pytest.raises((CheckFailed, RuntimeError)):
        runner.collection("zero")


def test_zero_scenario_must_not_accept_an_empty_closed_round(make_runner, monkeypatch):
    runner, _, _ = make_runner(scenario="zero", states=[snapshot(closed=True)])
    set_clock(monkeypatch, runner, Clock(now=99))
    with pytest.raises(CheckFailed):
        runner.collection("zero")


class MemoryController:
    instances = []

    def __init__(self, *args, **kwargs):
        self.state = faults.FaultState.RUNNING
        self.transitions = []
        self.args, self.kwargs = args, kwargs
        self.instances.append(self)

    @property
    def identity(self):
        return "test-controller"

    def _allowed(self, target):
        assert target == "worker-1"
        return target

    def inspect(self, target):
        self._allowed(target)
        return self.state

    def pause(self, target):
        self.transitions.append("pause")
        self.state = faults.FaultState.PAUSED

    def resume(self, target):
        self.transitions.append("resume")
        self.state = faults.FaultState.RUNNING


@pytest.mark.parametrize("aborted, completed", [(True, 1), (False, 1), (True, 2)])
def test_recovery_requires_abort_without_counting_it_as_success(make_runner, monkeypatch, aborted, completed):
    baseline = snapshot()
    states = [
        snapshot(),
        snapshot(),
        snapshot(round_number=2, completed=completed, target_aborted=aborted, aggregator=REPLACEMENT),
        snapshot(round_number=3, completed=2, target_aborted=True, aggregator=REPLACEMENT),
    ]
    runner, _, ledger = make_runner(scenario="recovery", states=states)
    ledger.completed_rounds = {0, 2}
    ledger.aborted_rounds = {1} if aborted else set()
    monkeypatch.setattr(faults, "DockerPauseController", MemoryController)
    set_clock(monkeypatch, runner, Clock())
    try:
        if aborted and completed == 1:
            runner.recovery(baseline, ROSTER)
            assert "recovery_publication" in runner.results.data["timings_seconds"]
        else:
            with pytest.raises(CheckFailed):
                runner.recovery(baseline, ROSTER)
    finally:
        runner.cleanups.close()


@pytest.mark.parametrize("mutated", [False, True])
def test_ephemeral_recovery_preserves_accepted_inputs_and_defers_restart(make_runner, monkeypatch, mutated):
    from vita_fl_td import faults

    baseline = snapshot(accepted=2)
    after = snapshot(round_number=2, completed=1, target_aborted=True, aggregator=REPLACEMENT, accepted=2)
    if mutated:
        after["policy"]["input_root"] = "0x" + "cc" * 32
    recovered = snapshot(round_number=3, completed=2, target_aborted=True, aggregator=REPLACEMENT, accepted=2)
    runner, _, ledger = make_runner(
        scenario="recovery",
        states=[baseline, baseline, after, recovered],
        faults={
            "kind": "docker",
            "targets": {AGGREGATOR: "worker-1"},
            "minimum_accepted_before_failure": 2,
            "ephemeral_identity": True,
        },
    )
    ledger.completed_rounds = {0, 2}
    ledger.aborted_rounds = {1}
    monkeypatch.setattr(faults, "DockerPauseController", MemoryController)
    set_clock(monkeypatch, runner, Clock())
    try:
        if mutated:
            with pytest.raises(CheckFailed, match="aborted_round_preserves_input_root"):
                runner.recovery(baseline, ROSTER)
        else:
            runner.recovery(baseline, ROSTER)
            assert MemoryController.instances[-1].transitions == ["pause"]
            assert runner.failed_participant == AGGREGATOR
            assert runner.results.data["restoration"]["participant_identity_restoration_expected"] is False
    finally:
        runner.cleanups.close()
    assert MemoryController.instances[-1].transitions == ["pause", "resume"]
    assert MemoryController.instances[-1].transitions == ["pause", "resume"]


def test_artifact_failure_turns_an_otherwise_successful_run_into_error(make_runner):
    runner, api, _ = make_runner()
    api.export_error = True
    cleaned = []
    runner.cleanups.callback(lambda: cleaned.append(True))
    result = runner.run()
    assert result["status"] == "ERROR"
    assert result["measurement_errors"]
    assert cleaned == [True]
    assert api.closed


def test_artifact_failure_preserves_an_existing_oracle_failure(make_runner):
    runner, api, ledger = make_runner()
    api.export_error = True
    ledger.evidences[1] = evidence(count=4)
    result = runner.run()
    assert result["status"] == "FAIL"
    assert result["errors"] and result["measurement_errors"]


def test_cleanup_failure_cannot_be_reported_as_a_success(make_runner):
    runner, _, _ = make_runner()

    def broken_cleanup():
        raise RuntimeError("worker not restored")

    runner.cleanups.callback(broken_cleanup)
    result = runner.run()
    assert result["status"] == "ERROR"
    assert any("cleanup failed" in error for error in result["errors"])


@pytest.mark.parametrize("observed_time, succeeds", [(99, True), (100, False)])
def test_early_requires_full_target_before_deadline(make_runner, monkeypatch, observed_time, succeeds):
    runner, _, ledger = make_runner(
        scenario="early",
        states=[
            snapshot(accepted=5, closed=True),
            snapshot(accepted=5, closed=True),
            snapshot(accepted=5, closed=True, target_completed=True),
        ],
    )
    ledger.closure_timestamp = 99
    runner.first_block = "0x20"
    released = []
    runner.upload_gate = SimpleNamespace(release=lambda: released.append(True))
    set_clock(monkeypatch, runner, Clock(now=observed_time))
    if succeeds:
        runner.collection("early")
        assert released == [True]
    else:
        with pytest.raises(CheckFailed):
            runner.collection("early")
        assert released == []


@pytest.mark.parametrize("scenario", ["early", "partial"])
def test_collection_rejects_an_aborted_round_immediately(make_runner, scenario):
    runner, _, _ = make_runner(scenario=scenario, states=[snapshot(target_aborted=True)])
    with pytest.raises(CheckFailed, match="collection_round_not_aborted"):
        runner.collection(scenario)


def verified_inference(round_number=3):
    return {
        "ok": True,
        "stage": "verified-and-transparency-logged",
        "verification": {"model_version": f"round-{round_number}", "dcap_collateral_verified": True},
        "model_provenance": {
            "model_cid": "trained-model",
            "round": round_number,
            "chain_id": 31337,
            "gm_storage": GM,
        },
    }


@pytest.mark.parametrize(
    "field, value",
    [
        ("model_cid", "another-model"),
        ("round", 2),
        ("chain_id", 1),
        ("gm_storage", "0x" + "99" * 20),
    ],
)
def test_inference_must_bind_to_this_system_and_exact_finalized_model(make_runner, monkeypatch, field, value):
    runner, _, _ = make_runner(scenario="inference", inference={"command": ["test-bridge"]})
    response = verified_inference()
    response["model_provenance"][field] = value
    monkeypatch.setattr(runner_module, "run_json_command", lambda *args, **kwargs: response)
    result = runner.run()
    assert result["status"] == "FAIL"
    assert result["errors"]


def test_inference_passes_explicit_system_identity_to_verifier(make_runner, monkeypatch):
    runner, _, _ = make_runner(scenario="inference", inference={"command": ["test-bridge"]})
    payloads = []

    def verified_command(command, payload, *args, **kwargs):
        payloads.append(payload)
        return verified_inference()

    monkeypatch.setattr(runner_module, "run_json_command", verified_command)
    result = runner.run()
    assert result["status"] == "PASS", result["errors"]
    assert payloads[0]["expected_system"]["gm_storage"] == GM
    assert payloads[0]["expected_system"]["chain_id"] == 31337
    assert payloads[0]["expected_model"]["model"] == "trained-model"
    assert payloads[0]["expected_model"]["model_round"] == 3


@pytest.mark.parametrize(
    "field, value",
    [
        ("committed", None),
        ("frozen", False),
        ("digest", None),
        ("digest", "0x" + "00" * 32),
        ("worker_count", 5),
        ("registered_worker_count", 5),
        ("roster", None),
        ("roster", MEMBERS[:5]),
        ("roster", MEMBERS[:5] + [MEMBERS[0]]),
        ("address", "0x" + "12" * 20),
    ],
)
def test_missing_or_inconsistent_committed_roster_cannot_pass(make_runner, field, value):
    runner, api, _ = make_runner()
    api.roster[field] = value
    result = runner.run()
    assert result["status"] == "FAIL"
    assert result["errors"]


def test_missing_roster_never_compares_equal_to_missing_roster(make_runner):
    runner, api, _ = make_runner()
    api.roster = None
    assert runner.run()["status"] == "FAIL"


@pytest.mark.parametrize("scenario", ["normal", "early", "partial"])
def test_unexpected_abort_is_rejected_despite_enough_successful_rounds(make_runner, scenario):
    runner, _, ledger = make_runner(scenario=scenario)
    ledger.completed_rounds = {0, 2, 3}
    ledger.aborted_rounds = {1}
    with pytest.raises(CheckFailed, match="only_expected_aborted_attempts"):
        runner.verify_attempts(snapshot(round_number=4, completed=3), expected_aborts=[])


def test_second_failure_is_not_silently_accepted_in_recovery(make_runner):
    runner, _, ledger = make_runner(scenario="recovery")
    ledger.completed_rounds = {0, 2, 4}
    ledger.aborted_rounds = {1, 3}
    with pytest.raises(CheckFailed, match="only_expected_aborted_attempts"):
        runner.verify_attempts(snapshot(round_number=5, completed=3), expected_aborts=[1])


def test_final_counter_must_be_explained_by_completed_attempt_flags(make_runner):
    runner, _, ledger = make_runner()
    ledger.completed_rounds = {0, 2}
    ledger.aborted_rounds = {1}
    with pytest.raises(CheckFailed, match="successful_counter_matches_attempts"):
        runner.verify_attempts(snapshot(round_number=3, completed=3), expected_aborts=[1])


def test_current_round_counts_after_publication_before_advancing(make_runner):
    runner, _, ledger = make_runner()
    ledger.completed_rounds = {0, 1, 2}
    final = snapshot(round_number=2, completed=3, current_completed=True)
    assert runner.verify_attempts(final, expected_aborts=[]) == [0, 1, 2]


def test_fast_recovery_may_publish_before_reselection_is_observed(make_runner, monkeypatch):
    fast = snapshot(round_number=3, completed=2, target_aborted=True, aggregator=REPLACEMENT)
    runner, _, ledger = make_runner(scenario="recovery", states=[snapshot(), fast, fast])
    ledger.completed_rounds = {0, 2}
    ledger.aborted_rounds = {1}
    monkeypatch.setattr(faults, "DockerPauseController", MemoryController)
    set_clock(monkeypatch, runner, Clock())
    runner.recovery(snapshot(), ROSTER)
    assert runner.results.data["attempts"]["completed"] == [0, 2]
    assert runner.results.data["attempts"]["aborted"] == [1]
    assert {block for _, _, block in ledger.flag_reads} == {"0x2a"}
    assert MemoryController.instances[-1].transitions == ["pause", "resume"]


def test_valid_recovery_finishes_with_exact_successes_and_one_abort(make_runner, monkeypatch):
    runner, _, ledger = make_runner(
        scenario="recovery",
        states=[
            snapshot(),
            snapshot(),
            snapshot(round_number=3, completed=2, target_aborted=True, aggregator=REPLACEMENT),
            snapshot(round_number=3, completed=2, target_aborted=True, aggregator=REPLACEMENT),
            snapshot(round_number=4, completed=3, target_aborted=True, aggregator=REPLACEMENT),
        ],
    )
    ledger.completed_rounds = {0, 2, 3}
    ledger.aborted_rounds = {1}
    monkeypatch.setattr(faults, "DockerPauseController", MemoryController)
    set_clock(monkeypatch, runner, Clock())
    result = runner.run()
    assert result["status"] == "PASS", result["errors"]
    assert result["attempts"]["completed"] == [0, 2, 3]
    assert result["attempts"]["aborted"] == [1]
    assert result["restoration"]["application_readiness"] == "not independently checked"


def _phala_worker_inventory(participants):
    return [
        {"account_address": account, "slot": slot, "worker": f"worker{slot}", "primary_cvm_id": f"worker-{slot + 1}"}
        for slot, account in enumerate(participants)
    ]


def test_phala_target_rejects_out_of_range_deployment_slot_before_any_mutation(make_runner, monkeypatch):
    monkeypatch.setenv("PHALA_CLOUD_API_KEY", "offline-test-placeholder")
    runner, api, _ = make_runner(scenario="recovery", faults={"kind": "phala"})
    api.workers = _phala_worker_inventory(ROSTER["roster"])
    api.workers[0]["slot"] = len(api.workers)
    created = []
    monkeypatch.setattr(faults, "PhalaFaultController", lambda *args, **kwargs: created.append(True))
    with pytest.raises(CheckFailed, match="phala_selected_worker_slot"):
        runner.recovery(snapshot(), ROSTER)
    assert created == []


def test_selected_aggregator_outside_roster_cannot_be_stopped(make_runner):
    runner, _, _ = make_runner(scenario="recovery")
    with pytest.raises(CheckFailed, match="selected_aggregator_in_run_roster"):
        runner.recovery(snapshot(aggregator="0x" + "12" * 20), ROSTER)


def test_chain_artifact_failure_does_not_prevent_independent_zip_collection(make_runner):
    runner, api, ledger = make_runner()

    def unavailable_logs(*args):
        raise RuntimeError("RPC logs unavailable")

    ledger.logs = unavailable_logs
    result = runner.run()
    assert result["status"] == "ERROR"
    assert (runner.results.directory / "observability.zip").read_bytes() == api.export_body
    assert any("chain-events" in error for error in result["measurement_errors"])


def test_http_success_with_json_error_body_is_not_an_observability_archive(make_runner):
    runner, api, _ = make_runner()
    api.export_body = b'{"error":"export failed"}'
    result = runner.run()
    assert result["status"] == "ERROR"
    assert not (runner.results.directory / "observability.zip").exists()
    assert (runner.results.directory / "chain-events.json").is_file()


def test_inference_timings_and_failed_mutations_remain_available_for_analysis(make_runner, monkeypatch):
    runner, _, _ = make_runner(scenario="manipulation", inference={"command": ["test-bridge"]})
    response = verified_inference()
    response["total_seconds"] = 12.5
    response["verification"]["duration_microseconds"] = 2500
    response["mutation_checks"] = [
        {"name": name, "passed": name != "changed_response", "elapsed_seconds": 0.2}
        for name in ("unmodified", "changed_response", "changed_request", "wrong_image", "changed_event_log")
    ]
    monkeypatch.setattr(runner_module, "run_json_command", lambda *args, **kwargs: response)
    result = runner.run()
    assert result["status"] == "FAIL"
    assert result["mutation_checks"] == response["mutation_checks"]
    assert result["timings_seconds"]["inference_total"] == 12.5
    assert result["timings_seconds"]["inference_model_execution"] == 0.0025


@pytest.mark.parametrize("duration", [None, "unknown", True, float("nan"), -1])
def test_invalid_optional_duration_is_not_reported_as_a_measurement(make_runner, monkeypatch, duration):
    runner, _, _ = make_runner(scenario="inference", inference={"command": ["test-bridge"]})
    response = verified_inference()
    response["total_seconds"] = duration
    response["verification"]["duration_microseconds"] = duration
    monkeypatch.setattr(runner_module, "run_json_command", lambda *args, **kwargs: response)
    result = runner.run()
    assert result["status"] == "PASS"
    assert "inference_total" not in result["timings_seconds"]
    assert "inference_model_execution" not in result["timings_seconds"]


def test_recovery_records_chain_quorum_without_inventing_local_duration(make_runner):
    runner, _, ledger = make_runner(scenario="recovery")
    ledger.completed_rounds = {0, 2}
    ledger.aborted_rounds = {1}
    ledger.quorum_events = complete_quorum_events()
    runner.record_recovery_quorum(snapshot(), AGGREGATOR)
    observed = runner.results.data["recovery_quorum"]
    assert observed["report_count"] == 3
    assert [vote["report_count"] for vote in observed["votes"]] == [1, 2, 3]
    assert [vote["quorum_reached"] for vote in observed["votes"]] == [False, False, True]
    assert observed["below_quorum_preserved"] is True
    assert (
        observed["abort_transaction_hash"]
        == observed["reselection_transaction_hash"]
        == observed["transaction_hash"]
    )
    assert observed["required_reports"] == 3
    assert observed["block_number"] == 41
    assert observed["transaction_hash"] == "0x" + "cc" * 32
    assert observed["block_timestamp_unix_seconds"] == 100
    assert observed["timing_basis"] == "chain-block-timestamp"
    assert "recovery_quorum" not in runner.results.data["timings_seconds"]
    rows = [
        json.loads(line)
        for line in (runner.results.directory / "observations.jsonl").read_text().splitlines()
    ]
    assert any(row["kind"] == "recovery_quorum" and row["value"] == observed for row in rows)


@pytest.mark.parametrize(
    "events",
    [
        [],
        [quorum_event(round_number=2)],
        [quorum_event(failed_aggregator=REPLACEMENT)],
        [quorum_event(count=2)],
        [quorum_event(count=0, required=0)],
        [{**quorum_event(), "address": GM}],
        [{**quorum_event(), "removed": True}],
    ],
)
def test_missing_or_unrelated_report_event_does_not_prove_recovery_quorum(make_runner, events):
    runner, _, ledger = make_runner(scenario="recovery")
    ledger.quorum_events = events
    with pytest.raises(CheckFailed, match="recovery_quorum_event_proven"):
        runner.record_recovery_quorum(snapshot(), AGGREGATOR)
    assert "recovery_quorum" not in runner.results.data


def test_phala_fault_uses_deployment_slot_even_if_it_differs_from_ledger_order(make_runner, monkeypatch):
    monkeypatch.setenv("PHALA_CLOUD_API_KEY", "offline-test-placeholder")
    fast = snapshot(round_number=3, completed=2, target_aborted=True, aggregator=REPLACEMENT)
    runner, api, ledger = make_runner(
        scenario="recovery",
        states=[snapshot(), fast, fast],
        faults={
            "kind": "phala",
            "target_allowlist": ["worker-1"],
            "timeout": 4,
            "transition_timeout": 100,
            "poll_interval": 0.25,
            "api_prefix": "https://provider.example/api/v1",
            "api_version": "2026-01-21",
        },
    )
    roster = ROSTER["roster"]
    api.workers = _phala_worker_inventory([*roster[1:3], roster[0], *roster[3:]])
    api.workers[0]["primary_cvm_id"] = "other-cvm"
    api.workers[2]["primary_cvm_id"] = "worker-1"
    ledger.completed_rounds, ledger.aborted_rounds = {0, 2}, {1}
    monkeypatch.setattr(faults, "PhalaFaultController", MemoryController)
    set_clock(monkeypatch, runner, Clock(duration=30))
    runner.recovery(snapshot(), ROSTER)
    adapter = MemoryController.instances[-1]
    assert adapter.args[1] == ["worker-1"]
    assert adapter.kwargs == {
        "timeout": 4,
        "transition_timeout": 30,
        "poll_interval": 0.25,
        "api_prefix": "https://provider.example/api/v1",
        "api_version": "2026-01-21",
    }


def test_disallowed_fault_target_is_rejected_before_adapter_construction(make_runner, monkeypatch):
    runner, _, _ = make_runner(
        scenario="recovery",
        faults={
            "kind": "docker",
            "targets": {AGGREGATOR: "worker-1"},
            "target_allowlist": ["other-worker"],
        },
    )
    before = len(MemoryController.instances)
    monkeypatch.setattr(faults, "DockerPauseController", MemoryController)
    with pytest.raises(CheckFailed, match="fault_target_allowlisted"):
        runner.recovery(snapshot(), ROSTER)
    assert len(MemoryController.instances) == before


@pytest.mark.parametrize("requested, expected", [(2, 2), (20, 4)])
def test_inference_timeouts_are_configured_and_clipped_to_budget(
    make_runner, monkeypatch, requested, expected
):
    runner, _, _ = make_runner(
        scenario="inference",
        inference={
            "command": ["test-bridge"],
            "timeout": requested,
            "timeout_seconds": requested,
        },
    )
    set_clock(monkeypatch, runner, Clock(duration=4))
    observed = []

    def command(_argv, payload, _output, timeout, **kwargs):
        observed.append((payload["timeout_seconds"], timeout))
        return verified_inference()

    monkeypatch.setattr(runner_module, "run_json_command", command)
    assert runner.run()["status"] == "PASS"
    assert observed == [(expected, expected)]


@pytest.mark.parametrize("execution_mode, verdict", [("cloud-agent", "PASS"), ("local-verifier", "FAIL")])
def test_cloud_agent_boundary_must_be_confirmed_by_adapter(make_runner, monkeypatch, execution_mode, verdict):
    runner, _, _ = make_runner(
        scenario="inference",
        inference={
            "mode": "cloud-agent",
            "command": ["test-cloud-bridge"],
            "expected_image_digest": "sha256:" + "ab" * 32,
        },
    )
    response = verified_inference()
    response.update(
        execution_mode=execution_mode, agent_session_id="test-session", agent_url="https://ui.test"
    )
    submitted = []

    def command(_argv, payload, *_args, **_kwargs):
        submitted.append(payload)
        return response

    monkeypatch.setattr(runner_module, "run_json_command", command)
    result = runner.run()
    assert result["status"] == verdict
    assert submitted[0]["index"] is None
    if verdict == "PASS":
        assert result["agent"]["session_id"] == "test-session"


def test_cloud_agent_timeout_bounds_the_entire_bridge_process(make_runner, monkeypatch):
    runner, _, _ = make_runner(
        scenario="inference",
        inference={
            "mode": "cloud-agent",
            "command": ["test-cloud-bridge"],
            "expected_image_digest": "sha256:" + "ab" * 32,
            "timeout_seconds": 7,
            "timeout": 100,
        },
    )
    limits = []
    response = verified_inference()
    response["execution_mode"] = "cloud-agent"

    def command(_argv, payload, _output, timeout, **_kwargs):
        limits.append((payload["timeout_seconds"], timeout))
        return response

    monkeypatch.setattr(runner_module, "run_json_command", command)
    assert runner.run()["status"] == "PASS"
    assert limits == [(7, 7)]


class MemoryGate:
    instances = []

    def __init__(self, *args, **kwargs):
        self.arm_calls = []
        self.released = False
        self.cleaned = False
        self.instances.append(self)

    def arm(self, *, round, allowed_clients):
        self.arm_calls.append((round, allowed_clients))
        self.allowed_clients = allowed_clients

    def release(self):
        self.released = True

    def cleanup(self):
        self.cleaned = True
        self.release()

    def status(self):
        allowed = MEMBERS[1 : 1 + self.allowed_clients]
        blocked = MEMBERS[1 + self.allowed_clients :]
        return {
            "round": 1,
            "roster": MEMBERS,
            "observed_aggregator": AGGREGATOR,
            "allowed_participants": allowed,
            "blocked_participants": blocked,
            "blocked_counts": {account: 1 for account in blocked},
        }


def five_round_fault_states(scenario, *, final_successes=6):
    changed = snapshot(round_number=2, completed=1, target_aborted=True, aggregator=REPLACEMENT)
    first_success = snapshot(round_number=3, completed=2, target_aborted=True, aggregator=REPLACEMENT)
    final = snapshot(
        round_number=final_successes + 1,
        completed=final_successes,
        target_aborted=True,
        aggregator=REPLACEMENT,
    )
    if scenario == "zero":
        return [snapshot(), snapshot(), snapshot(), changed, first_success, final]
    return [snapshot(), snapshot(), changed, first_success, final]


@pytest.mark.parametrize("scenario", ["recovery", "zero"])
def test_fault_run_requires_five_real_training_successes_after_bootstrap_and_abort(
    make_runner, monkeypatch, scenario
):
    monkeypatch.setattr(faults, "DockerPauseController", MemoryController)
    monkeypatch.setattr(faults, "ControlUploadGate", MemoryGate)
    runner, api, ledger = make_runner(
        scenario=scenario,
        training=Training(),
        states=five_round_fault_states(scenario),
        upload_gate={"kind": "control"},
    )
    ledger.completed_rounds, ledger.aborted_rounds = {0, 2, 3, 4, 5, 6}, {1}
    start = api.start

    def check_prearmed_start():
        assert MemoryGate.instances[-1].arm_calls == [(1, 0)]
        start()

    api.start = check_prearmed_start
    set_clock(monkeypatch, runner, Clock(now=200))
    result = runner.run()
    assert result["status"] == "PASS", result["errors"]
    assert api.saved["rounds"] == 5 and api.saved["worker_count"] == 6 and api.saved["client_limit"] == 5
    assert result["attempts"]["completed"] == [0, 2, 3, 4, 5, 6]
    assert result["attempts"]["aborted"] == [1]
    assert len([number for number in result["attempts"]["completed"] if number != 0]) == 5
    assert [vote["report_count"] for vote in result["recovery_quorum"]["votes"]] == [1, 2, 3]
    assert MemoryGate.instances[-1].released and MemoryGate.instances[-1].cleaned
    if scenario == "zero":
        assert len(result["upload_gate"]["blocked_participants"]) == 5
        assert "zero_quorum_after_deadline" in result["timings_seconds"]
        assert "zero_recovery_after_deadline" in result["timings_seconds"]
        assert "aggregator_reselection" not in result["timings_seconds"]
        assert "recovery_publication" not in result["timings_seconds"]
    else:
        assert MemoryController.instances[-1].transitions == ["pause", "resume"]


@pytest.mark.parametrize("scenario", ["recovery", "zero"])
def test_abort_plus_four_training_successes_is_insufficient_for_five_round_run(
    make_runner, monkeypatch, scenario
):
    monkeypatch.setattr(faults, "DockerPauseController", MemoryController)
    monkeypatch.setattr(faults, "ControlUploadGate", MemoryGate)
    runner, _, ledger = make_runner(
        scenario=scenario,
        training=Training(),
        states=five_round_fault_states(scenario, final_successes=5),
        upload_gate={"kind": "control"},
    )
    ledger.completed_rounds, ledger.aborted_rounds = {0, 2, 3, 4, 5}, {1}
    set_clock(monkeypatch, runner, Clock(now=200, duration=2))
    result = runner.run()
    assert result["status"] == "TIMEOUT", result["errors"]
    assert not any(check["name"] == "exact_successful_round_count" for check in result["checks"])
    assert MemoryGate.instances[-1].released and MemoryGate.instances[-1].cleaned


def test_zero_does_not_finish_after_negative_observation_without_real_quorum(make_runner, monkeypatch):
    monkeypatch.setattr(faults, "ControlUploadGate", MemoryGate)
    runner, _, ledger = make_runner(
        scenario="zero",
        training=Training(),
        states=five_round_fault_states("zero"),
        upload_gate={"kind": "control"},
    )
    ledger.completed_rounds, ledger.aborted_rounds = {0, 2, 3, 4, 5, 6}, {1}
    ledger.quorum_events = complete_quorum_events()[1:]
    set_clock(monkeypatch, runner, Clock(now=200))
    result = runner.run()
    assert result["status"] == "FAIL"
    assert any("recovery_quorum_event_proven" in error for error in result["errors"])
    assert "recovery_quorum" not in result
    assert MemoryGate.instances[-1].cleaned


def test_cloud_inference_can_require_five_fresh_training_rounds_before_request(make_runner, monkeypatch):
    runner, api, ledger = make_runner(
        scenario="inference",
        train_before_inference=True,
        training=Training(),
        states=[snapshot(), snapshot(round_number=6, completed=6)],
        inference={
            "mode": "cloud-agent",
            "command": ["test-bridge"],
            "expected_image_digest": "sha256:" + "ef" * 32,
        },
    )
    ledger.completed_rounds = set(range(6))
    ledger.finalized = lambda: {"model_round": 6, "model": "trained-model", "aggregator": AGGREGATOR}
    payloads = []

    def verified_command(command, payload, *args, **kwargs):
        assert api.started
        assert runner.results.data["attempts"]["completed"] == [0, 1, 2, 3, 4, 5]
        payloads.append(payload)
        return {**verified_inference(6), "execution_mode": "cloud-agent", "agent_session_id": "test-session"}

    monkeypatch.setattr(runner_module, "run_json_command", verified_command)
    result = runner.run()
    assert result["status"] == "PASS", result["errors"]
    assert len(payloads) == 1
    assert payloads[0]["index"] is None
    assert payloads[0]["expected_model"]["model_round"] == 6
    assert payloads[0]["manipulation"] is False
    assert result["agent"]["execution_mode"] == "cloud-agent"


def test_inference_without_fresh_training_flag_does_not_reset_or_start_training(make_runner, monkeypatch):
    runner, api, _ = make_runner(scenario="inference", inference={"command": ["test-bridge"]}, reset=True)
    monkeypatch.setattr(runner_module, "run_json_command", lambda *args, **kwargs: verified_inference())
    assert runner.config.train_before_inference is False
    assert runner.run()["status"] == "PASS"
    assert api.started is False
    assert not any(path in {"/api/training/reset", "/api/training/config"} for _, path, _ in api.requests)


def test_system_inference_does_not_claim_restored_worker_application_readiness(make_runner, monkeypatch):
    monkeypatch.setattr(faults, "DockerPauseController", MemoryController)
    runner, _, ledger = make_runner(
        scenario="recovery",
        training=Training(),
        states=five_round_fault_states("recovery"),
        verify_inference=True,
        inference={"command": ["test-bridge"]},
    )
    ledger.completed_rounds, ledger.aborted_rounds = {0, 2, 3, 4, 5, 6}, {1}
    ledger.finalized = lambda: {"model_round": 7, "model": "trained-model", "aggregator": REPLACEMENT}
    monkeypatch.setattr(runner_module, "run_json_command", lambda *args, **kwargs: verified_inference(7))
    set_clock(monkeypatch, runner, Clock(now=200))
    result = runner.run()
    assert result["status"] == "PASS", result["errors"]
    assert result["restoration"]["application_readiness"] == "not independently checked"
    assert result["restoration"]["system_inference_readiness"] == "verified inference succeeded"


def test_registered_roster_without_contribution_logs_cannot_pass_activity_audit(make_runner):
    runner, _, ledger = make_runner(
        training=Training(),
        verify_worker_participation=True,
        states=[snapshot(), snapshot(round_number=6, completed=6)],
    )
    ledger.completed_rounds = set(range(6))
    result = runner.run()
    assert result["status"] == "FAIL"
    assert any("all_workers_actually_worked" in error for error in result["errors"])
    assert "participation" not in result


def test_gate_cleanup_gets_fresh_budget_after_preceding_slow_worker_restoration(make_runner):
    runner, _, _ = make_runner(scenario="zero", upload_gate={"kind": "control", "timeout": 7})
    observed = []
    runner.upload_gate = SimpleNamespace(cleanup=lambda: observed.append(runner.budget.remaining()))
    runner.cleanups.callback(runner.cleanup_upload_gate)
    # ExitStack unwinds worker restoration first. Simulate the preceding action
    # consuming more time than the scenario/finalization budget had remaining.
    runner.cleanups.callback(lambda: setattr(runner.budget, "deadline", time.monotonic() - 180))
    runner.cleanups.close()
    assert len(observed) == 1
    assert 6 <= observed[0] <= 7
