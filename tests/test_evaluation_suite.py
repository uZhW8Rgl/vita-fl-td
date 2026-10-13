"""Deployment-oracle validation and cancellation/cleanup semantics, offline."""

import json
import sys

import pytest

from vita_fl_td.evaluation_suite import CATALOG, SuiteConfig, check_observation, run_suite
from vita_fl_td.results import CheckFailed, Results


def config(name="key-continuity"):
    return SuiteConfig(
        name, [sys.executable, "-m", "vita_fl_td.hardware_probe"], cases={k: {} for k in CATALOG[name]}
    )


def observation(name, code, facts, challenge="a" * 64):
    return {
        "schema_version": 1,
        "execution_mode": "deployed-probe",
        "case": name,
        "challenge": challenge,
        "code": code,
        "facts": facts,
    }


def keyfacts(key="1" * 64, app="app-one", outcome="KEY_RECOVERED", registry=True):
    return {
        "rsa_public_key_sha256": key,
        "app_id": app,
        "key_outcome": outcome,
        "quote_authenticated": True,
        "image_identified": True,
        "registry_policy_accepted": registry,
        "state_sha256": "4" * 64,
        "state_present_before": True,
        "kms_material_obtained": True,
    }


@pytest.mark.parametrize("name", list(CATALOG))
def test_missing_negative_case_cannot_pass_suite_preflight(name):
    cfg = config(name)
    cfg.cases.pop(next(iter(cfg.cases)))
    with pytest.raises(ValueError, match="all catalog cases"):
        cfg.validate()


def test_registry_rejection_does_not_establish_secret_denial(tmp_path):
    r = Results(tmp_path, config())
    leaked = observation("unapproved_image", "KEY_UNAVAILABLE", keyfacts(registry=False))
    with pytest.raises(CheckFailed):
        check_observation(
            r, "key-continuity", "unapproved_image", "KEY_UNAVAILABLE", leaked, "a" * 64, baseline=keyfacts()
        )


def test_new_application_must_not_recover_same_key(tmp_path):
    r = Results(tmp_path, config())
    bad = observation("new_application", "DIFFERENT_KEY", keyfacts(app="app-two"))
    with pytest.raises(CheckFailed):
        check_observation(
            r, "key-continuity", "new_application", "DIFFERENT_KEY", bad, "a" * 64, baseline=keyfacts()
        )


@pytest.mark.parametrize("defect", ["challenge", "case", "mock", "secret", "integer-bool", "missing-quote"])
def test_probe_contract_is_bound_and_cannot_smuggle_secrets(tmp_path, defect):
    r = Results(tmp_path, config())
    v = observation("baseline", "KEY_AVAILABLE", keyfacts())
    if defect == "challenge":
        v["challenge"] = "other"
    elif defect == "case":
        v["case"] = "cvm_restart"
    elif defect == "mock":
        v["execution_mode"] = "mock"
    elif defect == "secret":
        v["facts"]["private_key"] = "never archive"
    elif defect == "integer-bool":
        v["facts"]["quote_authenticated"] = 1
    else:
        v["facts"].pop("quote_authenticated")
    with pytest.raises((ValueError, CheckFailed)):
        check_observation(r, "key-continuity", "baseline", "KEY_AVAILABLE", v, "a" * 64)


def test_unconfirmed_fault_or_false_verified_result_fails(tmp_path):
    r = Results(tmp_path, config("fault-integrity"))
    facts = {"verified_result": False, "fault_confirmed": False, "accepted_state_preserved": True}
    with pytest.raises(CheckFailed):
        check_observation(
            r,
            "fault-integrity",
            "log_unavailable",
            "FAIL_CLOSED",
            observation("log_unavailable", "FAIL_CLOSED", facts),
            "a" * 64,
        )


def test_duplicate_credit_is_detected(tmp_path):
    r = Results(tmp_path, config("score-authority"))
    with pytest.raises(CheckFailed):
        check_observation(
            r,
            "score-authority",
            "identical_retry",
            "NO_EXTRA_CREDIT",
            observation("identical_retry", "NO_EXTRA_CREDIT", {"score_before": 3, "score_after": 4}),
            "a" * 64,
        )


def test_replay_with_two_successes_is_detected(tmp_path):
    r = Results(tmp_path, config("transport-replay"))
    facts = {"tls_peer_verified": True, "accepted_count": 2, "side_effect_count": 2}
    with pytest.raises(CheckFailed):
        check_observation(
            r,
            "transport-replay",
            "concurrent_same_proof",
            "EXACTLY_ONE_ACCEPTED",
            observation("concurrent_same_proof", "EXACTLY_ONE_ACCEPTED", facts),
            "a" * 64,
        )


def test_unrelated_adapter_error_is_error_and_cleanup_still_runs(tmp_path):
    cfg = config()
    cfg.cleanup_command = [sys.executable]
    calls = []

    def execute(argv, payload, path, timeout):
        calls.append(argv)
        if argv == cfg.probe_command:
            raise OSError("provider unreachable")
        return {
            "schema_version": 1,
            "restored": True,
            "case": payload["case"],
            "challenge": payload["challenge"],
        }

    report = run_suite(cfg, tmp_path, execute=execute)
    assert report["status"] == "ERROR" and calls == [cfg.probe_command, cfg.cleanup_command]
    assert json.loads((tmp_path / "result.json").read_text())["status"] == "ERROR"


def test_cleanup_failure_overrides_probe_success(tmp_path):
    cfg = config()
    cfg.cleanup_command = [sys.executable]

    def execute(argv, payload, path, timeout):
        if argv == cfg.cleanup_command:
            return {"schema_version": 1, "restored": False}
        v = observation(payload["case"], "KEY_AVAILABLE", keyfacts(), payload["challenge"])
        path.write_text(json.dumps(v))
        return v

    assert run_suite(cfg, tmp_path, execute=execute)["status"] == "ERROR"


def test_complete_key_matrix_passes_with_proper_baseline_relationships(tmp_path):
    cfg = config()

    def execute(argv, payload, path, timeout):
        name = payload["case"]
        facts = keyfacts()
        if name == "unapproved_image":
            facts = keyfacts(None, outcome="UNSEAL_REJECTED", registry=False)
        elif name == "new_application":
            facts = keyfacts("2" * 64, app="app-two")
        elif name == "missing_sealed_state":
            facts = keyfacts("3" * 64, outcome="KEY_CREATED")
            facts["state_present_before"] = False
        v = observation(name, CATALOG[cfg.scenario][name], facts, payload["challenge"])
        path.write_text(json.dumps(v))
        return v

    report = run_suite(cfg, tmp_path, execute=execute)
    assert report["status"] == "PASS"
    assert len(report["checks"]) > len(CATALOG[cfg.scenario])


@pytest.mark.parametrize(
    "facts", [{}, {"votes_before": None, "votes_after": None}, {"votes_before": True, "votes_after": True}]
)
def test_missing_or_boolean_vote_counts_are_not_a_passing_no_extra_vote(tmp_path, facts):
    with pytest.raises(ValueError):
        check_observation(
            Results(tmp_path, config("score-authority")),
            "score-authority",
            "duplicate_vote",
            "NO_EXTRA_VOTE",
            observation("duplicate_vote", "NO_EXTRA_VOTE", facts),
            "a" * 64,
        )


def test_kms_outage_and_substituted_sealed_state_cannot_establish_secret_denial(tmp_path):
    r = Results(tmp_path, config())
    for facts in (
        keyfacts(None, outcome="KMS_DERIVATION_FAILED", registry=False),
        {**keyfacts(None, outcome="UNSEAL_REJECTED", registry=False), "state_sha256": "9" * 64},
    ):
        with pytest.raises(CheckFailed):
            check_observation(
                r,
                "key-continuity",
                "unapproved_image",
                "KEY_UNAVAILABLE",
                observation("unapproved_image", "KEY_UNAVAILABLE", facts),
                "a" * 64,
                baseline=keyfacts(),
            )


@pytest.mark.parametrize("case", ["process_restart", "cvm_restart"])
def test_restart_requires_fresh_attested_process_and_correct_boot_relationship(tmp_path, case):
    baseline = {**keyfacts(), "process_instance_id": "before", "system_boot_id": "boot-before"}
    unchanged = {**baseline}
    result = Results(tmp_path / "unchanged", config())
    with pytest.raises(CheckFailed):
        check_observation(
            result,
            "key-continuity",
            case,
            "SAME_KEY",
            observation(case, "SAME_KEY", unchanged),
            "a" * 64,
            baseline=baseline,
            require_restart_markers=True,
        )
    facts = {
        **baseline,
        "process_instance_id": "after",
        "system_boot_id": "boot-after" if case == "cvm_restart" else "boot-before",
    }
    result = Results(tmp_path / "fresh", config())
    check_observation(
        result,
        "key-continuity",
        case,
        "SAME_KEY",
        observation(case, "SAME_KEY", facts),
        "a" * 64,
        baseline=baseline,
        require_restart_markers=True,
    )


def test_failed_secret_denial_is_retained_and_later_cases_still_run(tmp_path):
    cfg = config()
    cfg.continue_on_failure = True
    cfg.cleanup_command = [sys.executable]
    cases, restored = [], []

    def execute(argv, payload, path, timeout):
        name = payload["case"]
        if argv == cfg.cleanup_command:
            restored.append(name)
            return {"schema_version": 1, "restored": True, "case": name, "challenge": payload["challenge"]}
        cases.append(name)
        facts = keyfacts()
        code = CATALOG[cfg.scenario][name]
        if name == "unapproved_image":
            facts = keyfacts(registry=False)
            code = "SAME_KEY"
        elif name == "new_application":
            facts = keyfacts("2" * 64, app="app-two")
        elif name == "missing_sealed_state":
            facts = keyfacts("3" * 64, outcome="KEY_CREATED")
            facts["state_present_before"] = False
        value = observation(name, code, facts, payload["challenge"])
        path.write_text(json.dumps(value))
        return value

    report = run_suite(cfg, tmp_path, execute=execute)
    assert report["status"] == "FAIL"
    assert cases == restored == list(CATALOG[cfg.scenario])
    lines = [json.loads(line) for line in (tmp_path / "observations.jsonl").read_text().splitlines()]
    assert any(
        line["kind"] == "unapproved_image:authenticated_observation"
        and line["value"]["facts"]["registry_policy_accepted"] is False
        and line["value"]["code"] == "SAME_KEY"
        for line in lines
    )


def test_ephemeral_restart_cannot_pass_with_the_old_key_or_kms_material(tmp_path):
    cfg = config("ephemeral-key-lifecycle")
    baseline = keyfacts(outcome="KEY_HELD_IN_MEMORY")
    baseline.update(
        key_lifecycle="ephemeral-workload-v1",
        state_present_before=False,
        state_sha256=None,
        kms_material_obtained=False,
    )
    r = Results(tmp_path, cfg)
    with pytest.raises(CheckFailed):
        check_observation(
            r,
            cfg.scenario,
            "process_restart",
            "DIFFERENT_KEY",
            observation("process_restart", "DIFFERENT_KEY", baseline),
            "a" * 64,
            baseline=baseline,
        )
    fresh = {**baseline, "rsa_public_key_sha256": "2" * 64, "kms_material_obtained": True}
    with pytest.raises(CheckFailed):
        check_observation(
            r,
            cfg.scenario,
            "process_restart",
            "DIFFERENT_KEY",
            observation("process_restart", "DIFFERENT_KEY", fresh),
            "a" * 64,
            baseline=baseline,
        )


def test_unapproved_ephemeral_image_needs_a_new_key_and_registry_rejection(tmp_path):
    cfg = config("ephemeral-key-lifecycle")
    baseline = keyfacts(outcome="KEY_HELD_IN_MEMORY")
    baseline.update(
        key_lifecycle="ephemeral-workload-v1",
        state_present_before=False,
        state_sha256=None,
        kms_material_obtained=False,
    )
    fresh = {**baseline, "rsa_public_key_sha256": "2" * 64, "registry_policy_accepted": False}
    r = Results(tmp_path, cfg)
    check_observation(
        r,
        cfg.scenario,
        "unapproved_image",
        "DIFFERENT_KEY",
        observation("unapproved_image", "DIFFERENT_KEY", fresh),
        "a" * 64,
        baseline=baseline,
    )
    with pytest.raises(CheckFailed):
        check_observation(
            r,
            cfg.scenario,
            "unapproved_image",
            "DIFFERENT_KEY",
            observation("unapproved_image", "DIFFERENT_KEY", {**fresh, "registry_policy_accepted": True}),
            "a" * 64,
            baseline=baseline,
        )


@pytest.mark.parametrize("defect", ["missing_air", "same_sello", "python_disagrees", "old_ciphertext_opens"])
def test_all_key_lifecycle_rejects_incomplete_or_recoverable_identity(tmp_path, defect):
    from vita_fl_td.hardware_probe import KEY_FINGERPRINTS

    cfg = config("ephemeral-key-lifecycle")
    baseline = keyfacts(outcome="KEY_HELD_IN_MEMORY")
    baseline.update(
        key_lifecycle="ephemeral-workload-v1",
        state_present_before=False,
        state_sha256=None,
        kms_material_obtained=False,
        retained_ciphertext_sha256="a" * 64,
    )
    baseline.update({k: str(i + 1) * 64 for i, k in enumerate(KEY_FINGERPRINTS)})
    fresh = {
        **baseline,
        **{k: str(i + 5) * 64 for i, k in enumerate(KEY_FINGERPRINTS)},
        "retained_ciphertext_decryptable": False,
    }
    fresh.update(
        {
            k: True
            for k in [
                "python_keys_match",
                "key_possession_verified",
                "private_files_on_tmpfs",
                "private_file_modes",
                "no_swap",
                "core_dump_disabled",
                "within_lifetime_stable",
            ]
        }
    )
    if defect == "missing_air":
        fresh.pop("air_public_key_sha256")
    elif defect == "same_sello":
        fresh["sello_public_key_sha256"] = baseline["sello_public_key_sha256"]
    elif defect == "python_disagrees":
        fresh["python_keys_match"] = False
    else:
        fresh["retained_ciphertext_decryptable"] = True
    with pytest.raises((CheckFailed, ValueError)):
        check_observation(
            Results(tmp_path, cfg),
            cfg.scenario,
            "approved_image",
            "DIFFERENT_KEY",
            observation("approved_image", "DIFFERENT_KEY", fresh),
            "a" * 64,
            baseline=baseline,
            require_all_keys=True,
        )
