"""Quote/claims/manifest bindings with explicit synthetic provider appraisal."""

import copy
import hashlib
import json

import pytest
from test_transparency_air_audit import VITA_REPO, fixture, sut_air_bundle  # noqa: F401

from vita_fl_td import hardware_probe
from vita_fl_td.transparency_air_audit import AirAuditError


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
