"""Quote/claims/manifest bindings with explicit synthetic provider appraisal."""

import copy
import hashlib
import json

import pytest
from test_transparency_air_audit import VITA_REPO, fixture, sut_air_bundle  # noqa: F401

from vita_fl_td import hardware_probe
from vita_fl_td.transparency_air_audit import AirAuditError


def four_key_evidence(evidence):
    value, policy = copy.deepcopy(evidence)
    value["claims"].update(
        schema_version=5,
        key_lifecycle="ephemeral-workload-v1",
        state_present_before=False,
        state_sha256=None,
        kms_material_obtained=False,
        key_outcome="KEY_HELD_IN_MEMORY",
        process_instance_id="a" * 32,
        system_boot_id="11111111-2222-3333-4444-555555555555",
        action_public_key_sha256="3" * 64,
        sello_public_key_sha256="4" * 64,
        air_public_key_sha256="5" * 64,
        retained_ciphertext_sha256="6" * 64,
        retained_plaintext_model_sha256=None,
    )
    value["claims"].update({key: True for key in hardware_probe.CUSTODY_BOOLEANS})
    value["claims_json"] = json.dumps(value["claims"], separators=(",", ":"))
    quote = bytearray.fromhex(value["quote"])
    quote[568:632] = hashlib.sha512(b"VITA-FL:key-evaluation:v1\0" + value["claims_json"].encode()).digest()
    value["quote"] = quote.hex()
    return value, policy


def test_four_key_schema_binds_fingerprints_and_rejects_tampering(evidence):
    value, policy = four_key_evidence(evidence)
    claims, quote = hardware_probe.appraise(value, "a" * 64, policy, vita_repo=VITA_REPO)
    assert quote["verified"] and claims["python_keys_match"]
    value["claims"]["air_public_key_sha256"] = "7" * 64
    value["claims_json"] = json.dumps(value["claims"], separators=(",", ":"))
    with pytest.raises(AirAuditError, match="REPORTDATA_MISMATCH"):
        hardware_probe.appraise(value, "a" * 64, policy, vita_repo=VITA_REPO)


def test_unquoted_security_report_cannot_be_substituted(evidence):
    value, policy = four_key_evidence(evidence)
    value["security_report"] = {"challenge": "a" * 64, "checks": []}
    value["claims"]["security_report_sha256"] = "0" * 64
    value["claims_json"] = json.dumps(value["claims"], separators=(",", ":"))
    with pytest.raises(AirAuditError, match="SECURITY_REPORT_HASH_MISMATCH"):
        hardware_probe.appraise(value, "a" * 64, policy, vita_repo=VITA_REPO)


@pytest.fixture
def evidence(fixture):  # noqa: F811
    import yaml

    compose = fixture.bundle[8]
    image = next(iter(yaml.safe_load(json.loads(compose)["docker_compose_file"])["services"].values()))[
        "image"
    ]
    claims = {
        "schema_version": 1,
        "challenge": "a" * 64,
        "app_id": "synthetic-test-app",
        "app_compose_sha256": hashlib.sha256(compose.encode()).hexdigest(),
        "state_present_before": True,
        "state_sha256": "1" * 64,
        "kms_material_obtained": True,
        "key_outcome": "KEY_RECOVERED",
        "rsa_public_key_sha256": "2" * 64,
    }
    raw = json.dumps(claims, separators=(",", ":"), ensure_ascii=True)
    quote = bytearray(fixture.bundle[6])
    quote[568:632] = hashlib.sha512(b"VITA-FL:key-evaluation:v1\0" + raw.encode()).digest()
    value = {
        "claims_json": raw,
        "claims": claims,
        "quote": quote.hex(),
        "event_log": fixture.bundle[7],
        "app_compose": compose,
    }
    return value, {**fixture.policy, "variant_image_digest": image}


def test_quote_binds_exact_challenge_key_observation_and_measured_manifest(evidence):
    value, policy = evidence
    claims, quote = hardware_probe.appraise(value, "a" * 64, policy, vita_repo=VITA_REPO)
    assert claims["key_outcome"] == "KEY_RECOVERED"
    assert quote["verified"] is True


@pytest.mark.parametrize(
    "fault,code",
    [
        ("challenge", "CHALLENGE_MISMATCH"),
        ("claim", "REPORTDATA_MISMATCH"),
        ("compose", "MANIFEST_MISMATCH"),
        ("image", "VARIANT_IMAGE_MISMATCH"),
        ("private_field", "CLAIMS_SCHEMA_MISMATCH"),
        ("unknown_outcome", "CLAIMS_VALUE_MISMATCH"),
        ("quote", "REPORTDATA_MISMATCH"),
    ],
)
def test_binding_faults_have_specific_rejection_reasons(evidence, fault, code):
    value, policy = copy.deepcopy(evidence)
    challenge = "a" * 64
    if fault == "challenge":
        challenge = "b" * 64
    elif fault in {"claim", "private_field", "unknown_outcome"}:
        field, new = {
            "claim": ("rsa_public_key_sha256", "3" * 64),
            "private_field": ("private_key", "forbidden"),
            "unknown_outcome": ("key_outcome", "NETWORK_ERROR"),
        }[fault]
        value["claims"][field] = new
        value["claims_json"] = json.dumps(value["claims"], separators=(",", ":"))
    elif fault == "compose":
        value["app_compose"] += " "
    elif fault == "image":
        policy["variant_image_digest"] = "sha256:" + "ff" * 32
    else:
        q = bytearray.fromhex(value["quote"])
        q[568] ^= 1
        value["quote"] = q.hex()
    with pytest.raises(AirAuditError, match=code):
        hardware_probe.appraise(value, challenge, policy, vita_repo=VITA_REPO)


def test_restart_markers_are_bound_to_quote_and_expected_application(evidence):
    value, policy = copy.deepcopy(evidence)
    value["claims"].update(
        schema_version=2, process_instance_id="1" * 32, system_boot_id="11111111-2222-3333-4444-555555555555"
    )
    value["claims_json"] = json.dumps(value["claims"], separators=(",", ":"))
    q = bytearray.fromhex(value["quote"])
    q[568:632] = hashlib.sha512(b"VITA-FL:key-evaluation:v1\0" + value["claims_json"].encode()).digest()
    value["quote"] = q.hex()
    policy["expected_app_id"] = value["claims"]["app_id"]
    claims, appraisal = hardware_probe.appraise(value, "a" * 64, policy, vita_repo=VITA_REPO)
    assert appraisal["verified"] and claims["schema_version"] == 2
    altered = copy.deepcopy(value)
    altered["claims"]["system_boot_id"] = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    altered["claims_json"] = json.dumps(altered["claims"], separators=(",", ":"))
    with pytest.raises(AirAuditError, match="REPORTDATA_MISMATCH"):
        hardware_probe.appraise(altered, "a" * 64, policy, vita_repo=VITA_REPO)
    with pytest.raises(AirAuditError, match="APPLICATION_ID_MISMATCH"):
        hardware_probe.appraise(
            value, "a" * 64, {**policy, "expected_app_id": "other-app"}, vita_repo=VITA_REPO
        )


def test_lost_state_loss_response_reestablishes_deleted_state_before_retry(evidence, tmp_path, monkeypatch):
    import httpx

    value, policy = evidence
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(json.dumps(policy))
    monkeypatch.setenv("TEST_PROBE_TOKEN", "test-token")
    actual_client = httpx.Client
    requests, operations = [], []

    def handle(request):
        requests.append(request)
        if len(requests) == 1:
            raise httpx.RemoteProtocolError("lost response")
        return httpx.Response(200, json=value)

    def adapter(argv, payload, path, timeout):
        action = argv[0]
        operations.append(action)
        return {
            "schema_version": 1,
            "restored" if action == "restore" else "ready": True,
            "case": payload["case"],
            "challenge": payload["challenge"],
        }

    monkeypatch.setattr(
        hardware_probe.httpx,
        "Client",
        lambda **kw: actual_client(**kw, transport=httpx.MockTransport(handle)),
    )
    monkeypatch.setattr(hardware_probe, "run_json_command", adapter)
    monkeypatch.setattr(hardware_probe, "registry_decision", lambda *args: True)
    result = hardware_probe.execute(
        {
            "case": "missing_sealed_state",
            "scenario": "key-continuity",
            "challenge": "a" * 64,
            "evidence_directory": str(tmp_path / "evidence"),
            "configuration": {
                "policy_file": str(policy_file),
                "variant_image_digest": policy["variant_image_digest"],
                "vita_repo": str(VITA_REPO),
                "probe_token_env": "TEST_PROBE_TOKEN",
                "probe_url": "https://test.example/v1/evaluation/key",
                "work_directory": str(tmp_path),
                "prepare_command": ["prepare"],
                "restore_command": ["restore"],
            },
        }
    )
    assert operations == ["prepare", "restore", "prepare", "restore"]
    assert len(requests) == 2 and result["facts"]["quote_authenticated"]
    assert json.loads((tmp_path / "evidence/transport-retries.json").read_text()) == {"transport_errors": 1}


def test_ephemeral_claims_are_quote_bound_and_cannot_claim_persistent_recovery(evidence):
    value, policy = copy.deepcopy(evidence)
    value["claims"].update(
        schema_version=3,
        key_lifecycle="ephemeral-workload-v1",
        state_present_before=False,
        state_sha256=None,
        kms_material_obtained=False,
        key_outcome="KEY_HELD_IN_MEMORY",
    )
    value["claims_json"] = json.dumps(value["claims"], separators=(",", ":"))
    q = bytearray.fromhex(value["quote"])
    q[568:632] = hashlib.sha512(b"VITA-FL:key-evaluation:v1\0" + value["claims_json"].encode()).digest()
    value["quote"] = q.hex()
    claims, appraisal = hardware_probe.appraise(value, "a" * 64, policy, vita_repo=VITA_REPO)
    assert appraisal["verified"] and claims["key_lifecycle"] == "ephemeral-workload-v1"
    value["claims"]["kms_material_obtained"] = True
    value["claims_json"] = json.dumps(value["claims"], separators=(",", ":"))
    with pytest.raises(AirAuditError, match="EPHEMERAL_KEY_PROFILE_MISMATCH"):
        hardware_probe.appraise(value, "a" * 64, policy, vita_repo=VITA_REPO)
