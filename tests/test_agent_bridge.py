"""Bridge contracts plus optional real VITA verifier fixtures; no live services.

The portable tests exercise orchestration with a scripted client. The optional
tests reuse VITA's signed AIR and RA-TLS fixtures and real verification code.
Their quote-provider response is fixture data, so they do not validate live DCAP,
TLS transport, chain state, inference execution, or SCITT registration.
"""

import copy
import importlib
import json
import os
import pickle
import socket
import struct
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock

import pytest

from vita_fl_td import agent_bridge

GM = "0x" + "ab" * 20
REGISTRY = "0x" + "cd" * 20
IMAGE = "sha256:" + "cf" * 32
EXPECTED_FAILURES = [
    "RESPONSE_HASH_MISMATCH",
    "bundle request does not match the submitted request",
    "attested inference image digest violates local policy",
    "replayed RTMR3 does not match the signed quote",
]


@pytest.fixture(autouse=True)
def no_live_connections(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Bridge regression attempted a live network connection")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket.socket, "connect_ex", forbidden)
    # execute prepends its chosen VITA repository; isolate that test side effect.
    monkeypatch.setattr(sys, "path", list(sys.path))


@pytest.fixture
def scripted_client(monkeypatch):
    class AirVerificationError(ValueError):
        def __init__(self, code, message="fixture AIR error"):
            super().__init__(message)
            self.code = code

    class TeeInferenceVerificationError(RuntimeError):
        pass

    # Only the portable contract tests replace these imports. The optional tests
    # below import the application modules after monkeypatch has restored them.
    for name in ("tee_inference", "tee_inference.air", "tee_inference.air.v1"):
        module = ModuleType(name)
        module.__path__ = []
        monkeypatch.setitem(sys.modules, name, module)
    sys.modules["tee_inference.air.v1"].AirVerificationError = AirVerificationError

    manifest = {5: {1: 31337, 2: bytes.fromhex(GM[2:]), 3: 4, 4: "bafy-model-A", 5: b"m" * 32}}
    request = pickle.dumps({2: bytes(range(16)), 3: b"manifest-hash", 5: b"nonce"})
    response = pickle.dumps({6: struct.pack("<14d", *([0.1] * 13 + [0.9])), 7: bytes([0] * 13 + [1])})
    events = [{"imr": 3, "event_type": 0x08000001, "event": "system-ready", "event_payload": ""}]
    raw = pickle.dumps({2: request, 3: response, 7: json.dumps(events), 9: pickle.dumps(manifest)})
    session = object()
    client = SimpleNamespace(
        _decode_bundle=pickle.loads,
        decode_response=pickle.loads,
        decode_request=pickle.loads,
        decode_manifest=pickle.loads,
        encode_deterministic=pickle.dumps,
        TeeInferenceVerificationError=TeeInferenceVerificationError,
        AirVerificationError=AirVerificationError,
        DEFAULT_TEE_IMAGE_DIGEST=IMAGE,
        _required_contract_policy=lambda: (GM, REGISTRY, 31337, "https://rpc.invalid"),
        _post_job_inference=Mock(return_value=(raw, {}, session)),
        verify_tee_inference_bundle=Mock(),
    )

    def run(**kwargs):
        client._post_job_inference()
        return {"ok": True, "stage": "verified", "verification": {"scope": "scripted-contract"}}

    client.run_verified_tee_inference = Mock(side_effect=run)
    agent = ModuleType("agent")
    agent.tee_inference_client = client
    monkeypatch.setitem(sys.modules, "agent", agent)
    monkeypatch.setitem(sys.modules, "agent.tee_inference_client", client)
    return SimpleNamespace(client=client, raw=raw, request=request, session=session, manifest=manifest)


def prescribed_results(fixture):
    client = fixture.client
    return [
        {"verified": True},
        client.AirVerificationError(EXPECTED_FAILURES[0]),
        *(client.TeeInferenceVerificationError(reason) for reason in EXPECTED_FAILURES[1:]),
    ]


def payload(directory):
    return {
        "expected_system": {"gm_storage": GM.upper(), "device_registry": REGISTRY.upper(), "chain_id": 31337},
        "expected_model": {"model_round": 4, "model": "bafy-model-A"},
        "output_directory": str(directory),
        "expected_image_digest": IMAGE,
    }


def test_mutations_verify_original_first_and_reuse_the_captured_session(scripted_client):
    fixture = scripted_client
    fixture.client.verify_tee_inference_bundle.side_effect = prescribed_results(fixture)
    control, checks = agent_bridge.mutations(fixture.client, (fixture.raw, {}, fixture.session), IMAGE)
    assert control == {"verified": True}
    assert [item["name"] for item in checks] == [
        "unmodified",
        "changed_response",
        "changed_request",
        "wrong_image",
        "changed_event_log",
    ]
    assert all(item["passed"] for item in checks)
    calls = fixture.client.verify_tee_inference_bundle.call_args_list
    assert calls[0].args == (fixture.raw, fixture.request, IMAGE)
    assert all(call.kwargs["verified_session"] is fixture.session for call in calls)
    changed_response = pickle.loads(pickle.loads(calls[1].args[0])[3])
    assert struct.unpack("<14d", changed_response[6])[0] != 0.1
    assert calls[2].args[0] == fixture.raw
    assert calls[2].args[1] != fixture.request
    assert calls[3].args[:2] == (fixture.raw, fixture.request)
    assert calls[3].args[2] != IMAGE
    assert len(json.loads(pickle.loads(calls[4].args[0])[7])) == 2


@pytest.mark.parametrize("exception", [RuntimeError("unrelated failure"), ValueError("malformed data")])
def test_unrelated_exception_is_error_instead_of_a_passing_negative_test(scripted_client, exception):
    fixture = scripted_client
    fixture.client.verify_tee_inference_bundle.side_effect = [{"verified": True}, exception]
    with pytest.raises(type(exception), match=str(exception)):
        agent_bridge.mutations(fixture.client, (fixture.raw, {}, fixture.session), IMAGE)


@pytest.mark.parametrize("wrong_result", ["wrong-code", "unexpected-acceptance"])
def test_only_exact_air_failure_code_passes_response_mutation(scripted_client, wrong_result):
    fixture = scripted_client
    results = prescribed_results(fixture)
    results[1] = (
        fixture.client.AirVerificationError("SIGNATURE_INVALID")
        if wrong_result == "wrong-code"
        else {"verified": True}
    )
    fixture.client.verify_tee_inference_bundle.side_effect = results
    _, checks = agent_bridge.mutations(fixture.client, (fixture.raw, {}, fixture.session), IMAGE)
    assert checks[1]["expected"] == "RESPONSE_HASH_MISMATCH"
    assert checks[1]["passed"] is False
    assert checks[1]["actual"] == ("SIGNATURE_INVALID" if wrong_result == "wrong-code" else "accept")


def test_invalid_original_control_stops_before_any_mutation(scripted_client):
    fixture = scripted_client
    fixture.client.verify_tee_inference_bundle.side_effect = fixture.client.AirVerificationError(
        "SIGNATURE_INVALID"
    )
    with pytest.raises(fixture.client.AirVerificationError):
        agent_bridge.mutations(fixture.client, (fixture.raw, {}, fixture.session), IMAGE)
    assert fixture.client.verify_tee_inference_bundle.call_count == 1


@pytest.mark.parametrize(
    "field,value",
    [
        ("gm_storage", "0x" + "12" * 20),
        ("device_registry", "0x" + "34" * 20),
        ("chain_id", 31338),
    ],
)
def test_execute_rejects_a_different_configured_system_before_inference(
    scripted_client, tmp_path, field, value
):
    data = payload(tmp_path)
    data["expected_system"][field] = value
    with pytest.raises(RuntimeError, match="another system under test"):
        agent_bridge.execute(data, tmp_path)
    scripted_client.client.run_verified_tee_inference.assert_not_called()


@pytest.mark.parametrize("field,value", [("model_round", 5), ("model", "bafy-model-B")])
def test_execute_binds_exact_finalized_round_and_cid(scripted_client, tmp_path, field, value):
    data = payload(tmp_path)
    data["expected_model"][field] = value
    original_post = scripted_client.client._post_job_inference
    with pytest.raises(RuntimeError, match="another finalized model"):
        agent_bridge.execute(data, tmp_path)
    assert scripted_client.client._post_job_inference is original_post


def test_execute_exposes_manifest_provenance_and_restores_capture_hook(scripted_client, tmp_path):
    client = scripted_client.client
    original_post = client._post_job_inference
    result = agent_bridge.execute(payload(tmp_path), tmp_path)
    assert result["ok"] is True
    assert result["model_provenance"] == {
        "chain_id": 31337,
        "gm_storage": GM,
        "round": 4,
        "model_cid": "bafy-model-A",
        "model_hash": "0x" + (b"m" * 32).hex(),
    }
    assert client._post_job_inference is original_post


def test_execute_restores_capture_hook_when_live_verifier_raises(scripted_client, tmp_path):
    client = scripted_client.client
    original_post = client._post_job_inference
    client.run_verified_tee_inference.side_effect = RuntimeError("transport failed")
    with pytest.raises(RuntimeError, match="transport failed"):
        agent_bridge.execute(payload(tmp_path), tmp_path)
    assert client._post_job_inference is original_post


@pytest.fixture
def real_vita(monkeypatch):
    repo = Path(os.environ.get("VITA_FL_REPO", Path(__file__).resolve().parents[2] / "vita-fl"))
    if not (repo / "agent/tests/test_tee_inference_client.py").is_file():
        pytest.skip("optional real VITA fixtures unavailable; set VITA_FL_REPO to the application checkout")
    monkeypatch.syspath_prepend(str(repo))
    try:
        client = importlib.import_module("agent.tee_inference_client")
        fixtures = importlib.import_module("agent.tests.test_tee_inference_client")
    except ModuleNotFoundError as exc:
        pytest.skip(f"optional real VITA verifier dependency unavailable: {exc.name}")
    for key, value in fixtures.CONTRACT_POLICY_ENV.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("TEE_TRANSPORT_MODE", "mtls")
    return SimpleNamespace(repo=repo, client=client, fixtures=fixtures)


def test_real_signed_air_fixture_reaches_all_four_specific_mutation_rejections(real_vita):
    fixture = real_vita
    request, bundle = fixture.fixtures.valid_fixture()
    control, checks = agent_bridge.mutations(
        fixture.client, (bundle, {}, None), fixture.fixtures.IMAGE_DIGEST
    )
    assert control["dcap_collateral_verified"] is False  # Legacy offline fixture, not live attestation.
    assert all(item["passed"] for item in checks)
    assert [item["actual"] for item in checks[1:]] == EXPECTED_FAILURES
    assert fixture.client._decode_bundle(bundle)[2] == request


@pytest.mark.parametrize(
    "provenance_key,value,message",
    [
        (1, 31338, "model manifest chain ID violates local contract policy"),
        (2, b"z" * 20, "model manifest GMStorage address violates local contract policy"),
    ],
)
def test_real_verifier_rejects_manifest_chain_or_contract_substitution(
    real_vita, provenance_key, value, message
):
    client, fixtures = real_vita.client, real_vita.fixtures
    _, raw = fixtures.valid_fixture()
    bundle = client._decode_bundle(raw)
    manifest = client.decode_manifest(bundle[9])
    manifest[5][provenance_key] = value
    bundle[9] = client.encode_deterministic(manifest)
    with pytest.raises(client.TeeInferenceVerificationError, match=message):
        agent_bridge.mutations(client, (client.encode_deterministic(bundle), {}, None), fixtures.IMAGE_DIGEST)


@pytest.mark.parametrize(
    "model_field,substitute", [("model_round", 999), ("model", "different-finalized-cid")]
)
def test_execute_compares_real_verified_manifest_to_observed_finalized_model(
    real_vita, monkeypatch, tmp_path, model_field, substitute
):
    client, fixtures = real_vita.client, real_vita.fixtures
    request, raw = fixtures.valid_fixture()
    manifest = client.decode_manifest(client._decode_bundle(raw)[9])
    data = payload(tmp_path)
    data["expected_system"] = {
        "gm_storage": fixtures.GM_STORAGE_ADDRESS,
        "device_registry": fixtures.DEVICE_REGISTRY_ADDRESS,
        "chain_id": fixtures.CHAIN_ID,
    }
    data["expected_model"] = {"model_round": manifest[5][3], "model": manifest[5][4]}
    data["expected_image_digest"] = fixtures.IMAGE_DIGEST
    monkeypatch.setattr(client, "_post_job_inference", lambda *args, **kwargs: (raw, {}, None))

    def verified_offline_run(**kwargs):
        captured, _, session = client._post_job_inference()
        verification = client.verify_tee_inference_bundle(
            captured, request, fixtures.IMAGE_DIGEST, verified_session=session
        )
        return {"ok": True, "verification": verification}

    monkeypatch.setattr(client, "run_verified_tee_inference", verified_offline_run)
    assert agent_bridge.execute(data, real_vita.repo)["ok"] is True
    data["expected_model"][model_field] = substitute
    with pytest.raises(RuntimeError, match="another finalized model"):
        agent_bridge.execute(data, real_vita.repo)


def test_real_ratls_same_session_fixture_reaches_specific_mutation_failures(real_vita, monkeypatch, tmp_path):
    try:
        ratls = importlib.import_module("tee_inference.tests.test_ratls")
    except ModuleNotFoundError as exc:
        pytest.skip(f"optional VITA RA-TLS fixture dependency unavailable: {exc.name}")
    # Reuse the application's fixture factory; no copied verifier implementation.
    fixture = ratls.air_bundle.__wrapped__(tmp_path, monkeypatch)
    control, checks = agent_bridge.mutations(
        real_vita.client, (fixture.bundle, {}, fixture.verified_session), real_vita.fixtures.IMAGE_DIGEST
    )
    assert control["ratls_session_id"] == fixture.verified_session.session_id
    assert all(item["passed"] for item in checks)
    assert [item["actual"] for item in checks[1:]] == EXPECTED_FAILURES
    different_session = copy.copy(fixture.verified_session)
    object.__setattr__(different_session, "session_id", "00" * 32)
    with pytest.raises(real_vita.client.TeeInferenceVerificationError, match="another RA-TLS session"):
        agent_bridge.mutations(
            real_vita.client, (fixture.bundle, {}, different_session), real_vita.fixtures.IMAGE_DIGEST
        )


def test_inference_duration_excludes_subsequent_manipulations(scripted_client, tmp_path, monkeypatch):
    clock = [10.0]
    client = scripted_client.client
    original_run = client.run_verified_tee_inference

    def measured_run(**kwargs):
        result = original_run(**kwargs)
        clock[0] += 2
        return result

    def slow_mutations(*args):
        clock[0] += 50
        return {}, []

    monkeypatch.setattr(client, "run_verified_tee_inference", measured_run)
    monkeypatch.setattr(agent_bridge.time, "perf_counter", lambda: clock[0])
    monkeypatch.setattr(agent_bridge, "mutations", slow_mutations)
    request = dict(payload(tmp_path), manipulation=True)
    result = agent_bridge.execute(request, tmp_path)
    assert result["total_seconds"] == 2
    assert result["evaluation_seconds"] == 52
