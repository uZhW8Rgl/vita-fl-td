"""Reject malformed external adapters before a scenario can alter Control state."""

import socket
import subprocess
import sys

import pytest
import yaml

from vita_fl_td.config import Config, Training, load_config

GM = "0x" + "11" * 20
ACCOUNT = "0x" + "ab" * 20
DIGEST = "sha256:" + "ef" * 32


@pytest.fixture(autouse=True)
def offline_only(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Configuration preflight must not execute commands or contact a deployment")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    for key in ("TEE_INFERENCE_IMAGE_DIGEST", "TEE_INFERENCE_URL", "TD_TEST_PHALA_KEY"):
        monkeypatch.delenv(key, raising=False)


def configuration(**values):
    return Config(gm_storage_address=GM, verify_inference=False, **values)


@pytest.mark.parametrize("section", ["inference", "security"])
def test_unverified_scitt_is_rejected_before_any_scenario_runs(section):
    config = configuration(**{section: {"command": [sys.executable, "bridge.py", "--scitt-development"]}})
    with pytest.raises(ValueError, match="verified SCITT TLS"):
        config.validate(live=False)


def command_fault(**values):
    return {
        "kind": "command",
        "targets": {ACCOUNT: "worker-a"},
        "pause_argv": [sys.executable, "pause.py", "{target}"],
        "resume_argv": [sys.executable, "resume.py", "{target}"],
        "inspect_argv": [sys.executable, "inspect.py", "{target}"],
        **values,
    }


def write_yaml(tmp_path, value):
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(value))
    return path


@pytest.mark.parametrize("section", ["faults", "upload_gate", "inference", "context", "training"])
@pytest.mark.parametrize("invalid", [None, [], "shell text", 5])
def test_yaml_sections_must_be_mappings_before_loading_adapters(tmp_path, section, invalid):
    with pytest.raises(ValueError, match=section):
        load_config(write_yaml(tmp_path, {section: invalid}))


@pytest.mark.parametrize("invalid", ["python -m verifier", [], [""], ["python", 42], ["python", "\x00"]])
def test_inference_requires_an_actual_argv_list_even_during_offline_plan(invalid):
    with pytest.raises(ValueError, match="inference.command"):
        configuration(inference={"command": invalid}).validate()


@pytest.mark.parametrize("key", ["pause_argv", "resume_argv", "inspect_argv"])
def test_all_fault_commands_are_required_before_recovery(key):
    settings = command_fault()
    del settings[key]
    with pytest.raises(ValueError, match=key):
        configuration(scenario="recovery", faults=settings).validate()


@pytest.mark.parametrize(
    "command", [["pause"], ["pause", "--target={target}"], ["{target}"], ["pause", "{target}", "{target}"]]
)
def test_fault_target_substitution_is_one_separate_non_program_argument(command):
    with pytest.raises(ValueError, match="standalone"):
        configuration(faults=command_fault(pause_argv=command)).validate()


@pytest.mark.parametrize(
    "faults",
    [
        {"kind": "delete"},
        {"kind": ["docker"]},
        {"kind": "docker"},
        {"kind": "docker", "targets": {}},
        {"kind": "docker", "targets": {ACCOUNT.upper(): "worker"}},
        {"kind": "docker", "targets": {ACCOUNT: "--all"}},
    ],
)
def test_unsupported_fault_kind_or_ambiguous_target_mapping_is_rejected(faults):
    with pytest.raises(ValueError, match="faults"):
        configuration(faults=faults).validate()


@pytest.mark.parametrize(
    "settings",
    [
        {"gate_argv": ["gate"]},
        {"gate_argv": "gate arm", "release_argv": ["release"]},
        {"kind": "iptables", "gate_argv": ["gate"], "release_argv": ["release"]},
        {"gate_argv": ["gate"], "release_argv": ["release"], "context": []},
    ],
)
def test_upload_gate_requires_both_commands_and_valid_context(settings):
    with pytest.raises(ValueError, match="upload_gate"):
        configuration(scenario="partial", upload_gate=settings).validate()


@pytest.mark.parametrize("value", [True, 0, -1, "30", float("inf"), float("nan")])
def test_external_adapter_and_inference_timeouts_are_positive_finite_numbers(value):
    cases = [
        {"faults": command_fault(timeout=value)},
        {"upload_gate": {"gate_argv": ["gate"], "release_argv": ["release"], "timeout": value}},
        {"inference": {"timeout_seconds": value}},
    ]
    for case in cases:
        with pytest.raises(ValueError, match="positive and finite"):
            configuration(**case).validate()


@pytest.mark.parametrize(
    "settings",
    [
        {"index": True},
        {"index": -1},
        {"require_dcap": "false"},
        {"workdir": 4},
        {"expected_image_digest": "latest"},
        {"expected_image_digest": "sha256:" + "x" * 64},
        {"endpoint": "http://worker.example"},
        {"endpoint": "https://worker.example/v1/infer"},
        {"endpoint": "https://secret@worker.example"},
        {"endpoint": "https://worker.example:99999"},
    ],
)
def test_explicit_inference_policy_has_valid_types_and_origin_only_https(settings):
    with pytest.raises(ValueError, match="inference"):
        configuration(inference=settings).validate()


@pytest.mark.parametrize("digest", [DIGEST, "ghcr.io/example/inference@" + DIGEST])
def test_pinned_image_references_and_legitimate_agent_defaults_are_allowed(digest):
    for settings in (
        {"command": [sys.executable]},
        {
            "command": [sys.executable],
            "expected_image_digest": digest,
            "endpoint": "https://worker.example:8443/",
            "index": 0,
            "require_dcap": True,
        },
    ):
        configuration(scenario="inference", inference=settings).validate(live=True)


@pytest.mark.parametrize(
    "name,value",
    [
        ("TEE_INFERENCE_IMAGE_DIGEST", ""),
        ("TEE_INFERENCE_IMAGE_DIGEST", "latest"),
        ("TEE_INFERENCE_URL", "http://worker.example"),
    ],
)
def test_invalid_inherited_agent_policy_is_rejected_before_running(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=name):
        configuration(scenario="inference", inference={"command": [sys.executable]}).validate(live=True)


def test_explicit_yaml_policy_takes_precedence_over_unused_agent_environment(monkeypatch):
    monkeypatch.setenv("TEE_INFERENCE_IMAGE_DIGEST", "unused-invalid-default")
    monkeypatch.setenv("TEE_INFERENCE_URL", "unused-invalid-origin")
    configuration(
        scenario="inference",
        inference={
            "command": [sys.executable],
            "expected_image_digest": DIGEST,
            "endpoint": "https://worker.example",
        },
    ).validate(live=True)


def test_missing_executable_is_caught_live_but_remote_plan_remains_portable(tmp_path):
    config = configuration(scenario="inference", inference={"command": [str(tmp_path / "missing-python")]})
    config.validate()
    with pytest.raises(ValueError, match="inference.command executable is missing"):
        config.validate(live=True)


def test_relative_inference_executable_is_resolved_in_configured_workdir(tmp_path):
    executable = tmp_path / "bridge"
    executable.write_text("this file is inspected only, never executed")
    config = configuration(
        scenario="inference", inference={"command": ["./bridge"], "workdir": str(tmp_path)}
    )
    with pytest.raises(ValueError, match="not executable"):
        config.validate(live=True)
    executable.chmod(0o700)
    config.validate(live=True)
    config.inference["workdir"] = str(tmp_path / "missing-directory")
    with pytest.raises(ValueError, match="workdir"):
        config.validate(live=True)


def test_path_lookup_respects_relative_entries_after_workdir_change(tmp_path, monkeypatch):
    executable = tmp_path / "bridge"
    executable.write_text("not executed")
    executable.chmod(0o700)
    monkeypatch.setenv("PATH", ".")
    configuration(scenario="inference", inference={"command": ["bridge"], "workdir": str(tmp_path)}).validate(
        live=True
    )


def test_active_gate_and_fault_programs_are_preflighted_before_any_external_action(tmp_path):
    missing = str(tmp_path / "missing-adapter")
    cases = [
        configuration(
            scenario="partial", upload_gate={"gate_argv": [missing], "release_argv": [sys.executable]}
        ),
        configuration(scenario="recovery", faults=command_fault(pause_argv=[missing, "{target}"])),
        configuration(
            scenario="recovery",
            faults={"kind": "docker", "targets": {ACCOUNT: "worker-a"}, "docker_argv": [missing]},
        ),
    ]
    for config in cases:
        config.validate()
        with pytest.raises(ValueError, match="executable is missing"):
            config.validate(live=True)


def test_phala_key_environment_name_and_live_presence_are_validated(monkeypatch):
    config = configuration(scenario="recovery", faults={"kind": "phala", "api_key_env": "TD_TEST_PHALA_KEY"})
    config.validate()
    with pytest.raises(ValueError, match="API key environment"):
        config.validate(live=True)
    monkeypatch.setenv("TD_TEST_PHALA_KEY", "test-placeholder-key")
    config.validate(live=True)
    config.faults["api_key_env"] = ["not-an-environment-name"]
    with pytest.raises(ValueError, match="api_key_env"):
        config.validate()


def test_load_expands_policy_environment_without_coercing_invalid_yaml_types(tmp_path, monkeypatch):
    monkeypatch.setenv("TD_TEST_IMAGE", DIGEST)
    config = load_config(write_yaml(tmp_path, {"inference": {"expected_image_digest": "${TD_TEST_IMAGE}"}}))
    assert config.inference["expected_image_digest"] == DIGEST
    with pytest.raises(ValueError, match="must be a string"):
        load_config(write_yaml(tmp_path, {"inference": {"endpoint": 42}}))
    with pytest.raises(ValueError, match="unknown configuration"):
        load_config(write_yaml(tmp_path, {"training": {"rouns": 2}}))


def test_cloud_agent_requires_random_sample_and_independent_policy_before_network():
    settings = {"mode": "cloud-agent", "command": [sys.executable], "expected_image_digest": DIGEST}
    configuration(scenario="inference", inference=settings).validate(live=True)
    configuration(scenario="inference", inference={**settings, "index": None}).validate(live=True)
    with pytest.raises(ValueError, match="random sample"):
        configuration(scenario="inference", inference={**settings, "index": 0}).validate(live=True)
    with pytest.raises(ValueError, match="independent policy"):
        configuration(scenario="inference", inference={"mode": "cloud-agent"}).validate()


def test_inference_mode_must_describe_a_supported_execution_boundary():
    with pytest.raises(ValueError, match="inference.mode"):
        configuration(inference={"mode": "anything"}).validate()


def test_default_campaign_uses_six_workers_five_clients_and_five_training_rounds():
    config = configuration()
    config.validate()
    assert config.training == Training(
        worker_count=6, client_limit=5, rounds=5, epoch=1, model_submission_deadline_ms=45000
    )
    assert config.train_before_inference is False
    assert config.verify_worker_participation is False


@pytest.mark.parametrize("field", ["train_before_inference", "verify_worker_participation"])
@pytest.mark.parametrize("invalid", ["true", 1, None, []])
def test_new_execution_flags_require_yaml_booleans(tmp_path, field, invalid):
    with pytest.raises(ValueError, match=field + " must be boolean"):
        load_config(write_yaml(tmp_path, {field: invalid}))


def test_fresh_training_and_activity_policy_are_loaded_without_external_actions(tmp_path):
    config = load_config(
        write_yaml(
            tmp_path,
            {
                "scenario": "inference",
                "train_before_inference": True,
                "verify_worker_participation": True,
            },
        )
    )
    assert config.train_before_inference and config.verify_worker_participation
    assert config.training.rounds == 5


@pytest.mark.parametrize("scenario,allowed", [("early", 5), ("partial", 2), ("zero", 0), ("recovery", 2)])
def test_control_upload_gate_needs_no_external_shell_commands(scenario, allowed):
    config = configuration(
        scenario=scenario,
        allowed_clients=allowed,
        upload_gate={"kind": "control"},
        faults=command_fault() if scenario == "recovery" else {},
    )
    config.validate(live=True)


def test_recovery_command_gate_is_preflighted_before_training_starts(tmp_path):
    config = configuration(
        scenario="recovery",
        faults=command_fault(),
        upload_gate={"gate_argv": [str(tmp_path / "missing-gate")], "release_argv": [sys.executable]},
    )
    config.validate()
    with pytest.raises(ValueError, match="upload_gate.gate_argv executable is missing"):
        config.validate(live=True)
