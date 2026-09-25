"""Offline AIR audit tests with real Ed25519 signatures and synthetic TDX quotes.

The Phala HTTP responses are explicit mocks. These tests do not establish DCAP
validity of the synthetic quotes and must never contact a deployed service.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import socket
import sys
from pathlib import Path
from types import SimpleNamespace

import cbor2
import pytest

from vita_fl_td import transparency_air_audit as audit

VITA_REPO = Path(__file__).resolve().parents[2] / "vita-fl"
sys.path.insert(0, str(VITA_REPO))

from agent.tests.test_tee_inference_client import (  # noqa: E402
    CHAIN_ID,
    DEVICE_REGISTRY_ADDRESS,
    GM_STORAGE_ADDRESS,
    IMAGE_DIGEST,
    RUNTIME_RPC_URL,
)
from tee_inference.air.v1 import ATTESTATION_DOC_HASH, CWT_IAT, ENCLAVE_MEASUREMENTS  # noqa: E402
from tee_inference.protocol.v1 import encode_deterministic  # noqa: E402
from tee_inference.tests.test_ratls import air_bundle as sut_air_bundle  # noqa: E402, F401
from transport_security import attestation as attestation  # noqa: E402
from transport_security.tests.test_attestation import ApiResponse, api_value  # noqa: E402


@pytest.fixture(autouse=True)
def block_all_network(monkeypatch):
    def denied(*args, **kwargs):
        pytest.fail("AIR audit unit tests must not open a network connection")

    monkeypatch.setattr(socket, "create_connection", denied)
    monkeypatch.setattr(socket.socket, "connect", denied)
    monkeypatch.setattr(socket.socket, "connect_ex", denied)


class OfflinePhala:
    """Mock the provider boundary, keeping the submitted and raw bytes distinct."""

    def __init__(self, session_quote):
        self.session_quote = session_quote
        self.posts = []
        self.urls = []
        self.raw_reads = []
        self.raw_quotes = {}
        self.fault_target = None
        self.fault = None

    def open(self, request, timeout):
        assert timeout > 0
        self.urls.append(request.full_url)
        if request.get_method() == "POST":
            quote = bytes.fromhex(json.loads(request.data)["hex"])
            target = "session" if quote == self.session_quote else "inference"
            self.posts.append((target, quote))
            value = api_value(quote)
            self.raw_quotes[value["checksum"]] = (target, quote)
            if target == self.fault_target:
                if self.fault == "reject":
                    return ApiResponse({"success": False})
                if self.fault == "unverified":
                    value["quote"]["verified"] = False
                if self.fault == "body":
                    value["quote"]["body"]["mrtd"] = "ff" * 48
            return ApiResponse(value)
        assert request.get_method() == "GET"
        checksum = request.full_url.rsplit("/", 1)[-1]
        target, quote = self.raw_quotes[checksum]
        self.raw_reads.append((target, quote))
        if target == self.fault_target and self.fault == "raw":
            quote = quote[:-1] + bytes([quote[-1] ^ 1])
        return ApiResponse(quote, "application/octet-stream")


@pytest.fixture
def fixture(sut_air_bundle, monkeypatch):  # noqa: F811
    # The protocol vector intentionally uses a placeholder provenance digest.
    # Production binds that digest to the native artifact; repair this fixture
    # and let the real emitter sign the resulting request and model binding.
    original = cbor2.loads(sut_air_bundle.bundle)
    manifest = cbor2.loads(original[9])
    manifest[5][5] = manifest[4][3]
    emitter = sut_air_bundle.emitter
    emitter.manifest = manifest
    emitter.manifest_bytes = encode_deterministic(manifest)
    emitter.manifest_hash = hashlib.sha256(emitter.manifest_bytes).digest()
    request = cbor2.loads(sut_air_bundle.request)
    request[3] = emitter.manifest_hash
    request[6] = sut_air_bundle.session.claims["issued_at"] * 1000
    sut_air_bundle.request = encode_deterministic(request)
    response = cbor2.loads(sut_air_bundle.response)
    response[3] = hashlib.sha256(sut_air_bundle.request).digest()
    response[4] = emitter.manifest_hash
    sut_air_bundle.response = encode_deterministic(response)
    sut_air_bundle.bundle = emitter.emit(
        sut_air_bundle.request, sut_air_bundle.response, session=sut_air_bundle.session
    )
    bundle = cbor2.loads(sut_air_bundle.bundle)
    session = attestation.decode_session_evidence(bundle[11])
    measurements = attestation.parse_tdx_quote(session["quote"])
    manifest = cbor2.loads(bundle[9])
    provider = OfflinePhala(session["quote"])
    monkeypatch.setattr(attestation.urllib.request, "build_opener", lambda *args: provider)
    policy = {
        "expected_image_digest": IMAGE_DIGEST,
        "expected_system": {
            "chain_id": CHAIN_ID,
            "gm_storage": GM_STORAGE_ADDRESS,
            "device_registry": DEVICE_REGISTRY_ADDRESS,
        },
        "expected_model": {"model_round": manifest[5][3], "model": manifest[5][4]},
        "expected_runtime_rpc_url": RUNTIME_RPC_URL,
        "allowed_platform_measurements": [
            {name: measurements[name].hex() for name in ("mrtd", "rtmr0", "rtmr1", "rtmr2")}
        ],
        "receiver_origin": "https://tee.example",
        "receiver_sello_public_key": (b"s" * 32).hex(),
    }
    return SimpleNamespace(
        sut=sut_air_bundle,
        bundle=bundle,
        session=session,
        policy=policy,
        provider=provider,
        now=session["claims"]["issued_at"],
    )


def verify(fixture, *, evidence=None, policy=None, verification_time=None):
    return audit.audit_evidence(
        fixture.sut.bundle if evidence is None else evidence,
        fixture.policy if policy is None else policy,
        vita_repo=VITA_REPO,
        verification_time=fixture.now if verification_time is None else verification_time,
    )


def verify_session(fixture, *, evidence=None, policy=None, verification_time=None):
    return audit.audit_session(
        fixture.bundle[11] if evidence is None else evidence,
        fixture.policy if policy is None else policy,
        vita_repo=VITA_REPO,
        verification_time=fixture.now if verification_time is None else verification_time,
    )


def assert_audit_error(error):
    assert isinstance(error, audit.AirAuditError)
    assert isinstance(error.stage, str) and error.stage
    assert isinstance(error.code, str) and error.code


def resign(fixture, bundle, change):
    tagged = cbor2.loads(bundle[4])
    protected, unprotected, payload, _ = tagged.value
    claims = cbor2.loads(payload)
    change(claims)
    payload = encode_deterministic(claims)
    signature = fixture.sut.emitter.signing_key.sign(
        encode_deterministic(["Signature1", protected, b"", payload])
    ).signature
    bundle[4] = cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, payload, signature]), canonical=True)
    return encode_deterministic(bundle)


def test_real_air_signature_and_both_quote_provider_round_trips(fixture):
    result = verify(fixture)
    assert result["ok"] is True
    assert result["air_signature_verified"] is True
    assert result["original_tls_connection_verified"] is False
    assert result["verification_time"] == fixture.now
    assert result["bundle_sha256"] == hashlib.sha256(fixture.sut.bundle).hexdigest()
    assert result["request_sha256"] == hashlib.sha256(fixture.sut.request).hexdigest()
    assert result["response_sha256"] == hashlib.sha256(fixture.sut.response).hexdigest()
    assert result["manifest_sha256"] == hashlib.sha256(fixture.bundle[9]).hexdigest()
    assert result["session"]["session_id"] == hashlib.sha256(fixture.bundle[11]).hexdigest()
    assert result["session"]["receiver_origin"] == fixture.policy["receiver_origin"]
    assert result["session"]["tls_spki_sha256"] == fixture.session["claims"]["tls_spki_sha256"].hex()
    assert result["session"]["sello_public_key"] == fixture.policy["receiver_sello_public_key"]
    assert result["inference_quote"]["quote_sha256"] == hashlib.sha256(fixture.bundle[6]).hexdigest()
    assert result["inference_quote"]["verified"] is True
    assert result["model_provenance"]["round"] == fixture.policy["expected_model"]["model_round"]
    assert result["model_provenance"]["model_cid"] == fixture.policy["expected_model"]["model"]
    assert result["verification_scope"]
    assert result["limitations"]
    for relative, digest in result["verifier_source"]["source_sha256"].items():
        assert digest == hashlib.sha256((VITA_REPO / relative).read_bytes()).hexdigest()
    assert {kind for kind, _ in fixture.provider.posts} == {"session", "inference"}
    assert len(fixture.provider.posts) == len(fixture.provider.raw_reads) == 2
    assert fixture.provider.posts == fixture.provider.raw_reads
    assert fixture.bundle[6] != fixture.session["quote"]


def test_session_audit_verifies_only_its_own_quote(fixture):
    result = verify_session(fixture)
    assert result["ok"] is True
    assert result["session_id"] == hashlib.sha256(fixture.bundle[11]).hexdigest()
    assert result["original_tls_connection_verified"] is False
    assert result["expired_at_audit_time"] is False
    assert (
        result["quote_verification"]["quote_sha256"] == hashlib.sha256(fixture.session["quote"]).hexdigest()
    )
    assert fixture.provider.posts == [("session", fixture.session["quote"])]
    assert fixture.provider.raw_reads == fixture.provider.posts


def test_audit_does_not_manufacture_online_verified_session(fixture, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("A transparency audit cannot claim to verify a live TLS peer")

    monkeypatch.setattr(attestation, "VerifiedSession", forbidden)
    monkeypatch.setattr(attestation, "verify_session_evidence", forbidden)
    assert verify(fixture)["ok"] is True


@pytest.mark.parametrize("target", ["session", "inference"])
@pytest.mark.parametrize("fault", ["reject", "unverified", "body", "raw"])
def test_each_quote_requires_independent_provider_acceptance_and_exact_raw_bytes(fixture, target, fault):
    fixture.provider.fault_target = target
    fixture.provider.fault = fault
    with pytest.raises(audit.AirAuditError) as error:
        verify(fixture)
    assert_audit_error(error.value)
    assert error.value.stage == f"{target}-quote"
    assert target in [kind for kind, _ in fixture.provider.posts]


@pytest.mark.parametrize(
    "mutation",
    ["signature", "response", "request", "quote", "reportdata", "session_hash", "air_key", "manifest"],
)
def test_modified_air_evidence_is_rejected(fixture, mutation):
    bundle = copy.deepcopy(fixture.bundle)
    if mutation == "signature":
        tagged = cbor2.loads(bundle[4])
        fields = list(tagged.value)
        fields[3] = fields[3][:-1] + bytes([fields[3][-1] ^ 1])
        bundle[4] = cbor2.dumps(cbor2.CBORTag(18, fields), canonical=True)
    elif mutation in {"response", "request", "manifest"}:
        index = {"response": 3, "request": 2, "manifest": 9}[mutation]
        value = cbor2.loads(bundle[index])
        if mutation == "response":
            value[8] += 1
        elif mutation == "request":
            value[4] = bytes([value[4][0] ^ 1]) + value[4][1:]
        else:
            value[3] = "round-999"
        bundle[index] = encode_deterministic(value)
    else:
        index = {"quote": 6, "reportdata": 10, "session_hash": 12, "air_key": 5}[mutation]
        bundle[index] = bundle[index][:-1] + bytes([bundle[index][-1] ^ 1])
    with pytest.raises(audit.AirAuditError) as error:
        verify(fixture, evidence=encode_deterministic(bundle))
    assert_audit_error(error.value)


@pytest.mark.parametrize("claim", ["sello_public_key", "challenge", "tls_spki_sha256", "air_public_key"])
@pytest.mark.parametrize("entrypoint", ["session", "inference"])
def test_session_claim_mutations_must_match_session_quote(fixture, claim, entrypoint):
    session = copy.deepcopy(fixture.session)
    session["claims"][claim] = b"x" * 32
    evidence = encode_deterministic(session)
    if entrypoint == "inference":
        bundle = copy.deepcopy(fixture.bundle)
        bundle[11] = evidence
        bundle[12] = hashlib.sha256(evidence).digest()
        evidence = encode_deterministic(bundle)
    function = verify_session if entrypoint == "session" else verify
    with pytest.raises(audit.AirAuditError) as error:
        function(fixture, evidence=evidence)
    assert_audit_error(error.value)


@pytest.mark.parametrize("claim", ["origin", "sello_public_key"])
def test_even_self_consistent_attested_session_must_match_registered_receiver(fixture, claim):
    session = copy.deepcopy(fixture.session)
    session["claims"][claim] = "https://another.example" if claim == "origin" else b"z" * 32
    quote = bytearray(session["quote"])
    quote[568:632] = attestation.session_report_data(session["claims"])
    session["quote"] = bytes(quote)
    fixture.provider.session_quote = session["quote"]
    with pytest.raises(audit.AirAuditError) as error:
        verify_session(fixture, evidence=encode_deterministic(session))
    assert_audit_error(error.value)


@pytest.mark.parametrize("field", ["event_log", "app_compose"])
@pytest.mark.parametrize("entrypoint", ["session", "inference"])
def test_each_quote_requires_measured_deployment_binding(fixture, field, entrypoint):
    if entrypoint == "session":
        evidence = copy.deepcopy(fixture.session)
        evidence[field] = "[]" if field == "event_log" else "{}"
        function = verify_session
    else:
        evidence = copy.deepcopy(fixture.bundle)
        evidence[7 if field == "event_log" else 8] = "[]" if field == "event_log" else "{}"
        function = verify
    with pytest.raises(audit.AirAuditError) as error:
        function(fixture, evidence=encode_deterministic(evidence))
    assert_audit_error(error.value)


@pytest.mark.parametrize(
    "path,replacement",
    [
        (("expected_image_digest",), "sha256:" + "ab" * 32),
        (("expected_system", "chain_id"), CHAIN_ID + 1),
        (("expected_system", "gm_storage"), "0x" + "ab" * 20),
        (("expected_system", "device_registry"), "0x" + "ab" * 20),
        (("expected_model", "model_round"), 999),
        (("expected_model", "model"), "bafy-another-model"),
        (("expected_runtime_rpc_url",), "https://another-runtime.example"),
        (("receiver_origin",), "https://another-receiver.example"),
        (("receiver_sello_public_key",), "ab" * 32),
        (
            ("allowed_platform_measurements",),
            [{name: "ff" * 48 for name in ("mrtd", "rtmr0", "rtmr1", "rtmr2")}],
        ),
    ],
)
def test_external_expected_identity_and_model_policy_are_enforced(fixture, path, replacement):
    policy = copy.deepcopy(fixture.policy)
    target = policy
    for component in path[:-1]:
        target = target[component]
    target[path[-1]] = replacement
    with pytest.raises(audit.AirAuditError) as error:
        verify(fixture, policy=policy)
    assert_audit_error(error.value)


def test_optional_exact_bundle_digest_is_checked(fixture):
    policy = copy.deepcopy(fixture.policy)
    policy["expected_bundle_sha256"] = hashlib.sha256(fixture.sut.bundle).hexdigest()
    assert verify(fixture, policy=policy)["ok"] is True
    policy["expected_bundle_sha256"] = "ab" * 32
    with pytest.raises(audit.AirAuditError) as error:
        verify(fixture, policy=policy)
    assert_audit_error(error.value)


def test_validly_signed_measurements_must_equal_inference_quote(fixture):
    bundle = copy.deepcopy(fixture.bundle)
    evidence = resign(fixture, bundle, lambda claims: claims[ENCLAVE_MEASUREMENTS].update(pcr0=b"x" * 48))
    with pytest.raises(audit.AirAuditError) as error:
        verify(fixture, evidence=evidence)
    assert_audit_error(error.value)


@pytest.mark.parametrize("iat_offset", [-31, 31])
def test_signed_air_time_cannot_precede_session_or_exceed_fresh_clock_skew(fixture, iat_offset):
    bundle = copy.deepcopy(fixture.bundle)
    evidence = resign(fixture, bundle, lambda claims: claims.update({CWT_IAT: fixture.now + iat_offset}))
    with pytest.raises(audit.AirAuditError) as error:
        verify(fixture, evidence=evidence)
    assert_audit_error(error.value)


@pytest.mark.parametrize("iat_offset", [-30, 30])
def test_signed_air_time_accepts_the_documented_clock_skew_boundary(fixture, iat_offset):
    bundle = copy.deepcopy(fixture.bundle)
    evidence = resign(fixture, bundle, lambda claims: claims.update({CWT_IAT: fixture.now + iat_offset}))
    assert verify(fixture, evidence=evidence)["ok"] is True


def test_air_freshness_uses_trusted_verification_time(fixture):
    bundle = copy.deepcopy(fixture.bundle)
    evidence = resign(fixture, bundle, lambda claims: claims.update({CWT_IAT: fixture.now}))
    assert verify(fixture, evidence=evidence, verification_time=fixture.now + 330)["ok"] is True
    with pytest.raises(audit.AirAuditError) as error:
        verify(fixture, evidence=evidence, verification_time=fixture.now + 331)
    assert_audit_error(error.value)


def test_default_air_freshness_uses_td_wall_clock_not_evidence_time(fixture, monkeypatch):
    monkeypatch.setattr(audit.time, "time", lambda: fixture.now + 3600)
    with pytest.raises(audit.AirAuditError) as error:
        audit.audit_evidence(fixture.sut.bundle, fixture.policy, vita_repo=VITA_REPO)
    assert_audit_error(error.value)


def test_future_session_is_rejected_against_trusted_verification_time(fixture):
    with pytest.raises(audit.AirAuditError) as error:
        verify_session(fixture, verification_time=fixture.now - 31)
    assert_audit_error(error.value)


def test_expired_session_can_be_audited_as_historical_cryptographic_binding(fixture):
    result = verify_session(fixture, verification_time=fixture.now + 3600)
    assert result["ok"] is True
    assert result["expired_at_audit_time"] is True
    assert result["original_tls_connection_verified"] is False


def test_fresh_air_can_finish_after_session_admission_expired(fixture):
    bundle = copy.deepcopy(fixture.bundle)
    now = fixture.now + 3600
    evidence = resign(fixture, bundle, lambda claims: claims.update({CWT_IAT: now}))
    assert verify(fixture, evidence=evidence, verification_time=now)["ok"] is True


@pytest.mark.parametrize("entrypoint", ["session", "inference"])
@pytest.mark.parametrize(
    "payload",
    [b"", b"invalid", cbor2.dumps({"verified": True, "dcap_collateral_verified": True}, canonical=True)],
)
def test_agent_boolean_claims_and_malformed_bytes_are_not_evidence(fixture, entrypoint, payload):
    function = verify_session if entrypoint == "session" else verify
    with pytest.raises(audit.AirAuditError) as error:
        function(fixture, evidence=payload)
    assert_audit_error(error.value)


def test_air_v1_is_not_accepted_as_session_bound_evidence(fixture):
    with pytest.raises(audit.AirAuditError) as error:
        verify(fixture, evidence=fixture.sut.original_bundle)
    assert_audit_error(error.value)


def test_trailing_cbor_data_is_rejected(fixture):
    with pytest.raises(audit.AirAuditError) as error:
        verify(fixture, evidence=fixture.sut.bundle + b"\x00")
    assert_audit_error(error.value)


def test_inference_quote_reportdata_is_checked_even_when_air_quote_hash_is_resigned(fixture):
    bundle = copy.deepcopy(fixture.bundle)
    quote = bytearray(bundle[6])
    quote[568] ^= 1
    bundle[6] = bytes(quote)
    evidence = resign(
        fixture,
        bundle,
        lambda claims: claims.update({ATTESTATION_DOC_HASH: hashlib.sha256(bundle[6]).digest()}),
    )
    with pytest.raises(audit.AirAuditError) as error:
        verify(fixture, evidence=evidence)
    assert error.value.stage == "inference-quote"
    assert_audit_error(error.value)


@pytest.mark.parametrize("milliseconds_after_air", [30_000, 30_001])
def test_request_timestamp_must_not_follow_signed_air_time_beyond_skew(
    fixture, monkeypatch, milliseconds_after_air
):
    monkeypatch.setattr("tee_inference.service.attestation.time.time", lambda: fixture.now)
    request = cbor2.loads(fixture.sut.request)
    request[6] = fixture.now * 1000 + milliseconds_after_air
    raw_request = encode_deterministic(request)
    response = cbor2.loads(fixture.sut.response)
    response[3] = hashlib.sha256(raw_request).digest()
    evidence = fixture.sut.emitter.emit(
        raw_request, encode_deterministic(response), session=fixture.sut.session
    )
    if milliseconds_after_air == 30_000:
        assert verify(fixture, evidence=evidence)["ok"] is True
    else:
        with pytest.raises(audit.AirAuditError) as error:
            verify(fixture, evidence=evidence)
        assert error.value.stage == "air-time"
        assert error.value.code == "REQUEST_TIMESTAMP_AFTER_INFERENCE"


def test_optional_external_request_digest_is_checked(fixture):
    policy = copy.deepcopy(fixture.policy)
    policy["expected_request_sha256"] = hashlib.sha256(fixture.sut.request).hexdigest()
    assert verify(fixture, policy=policy)["ok"] is True
    policy["expected_request_sha256"] = "ab" * 32
    with pytest.raises(audit.AirAuditError) as error:
        verify(fixture, policy=policy)
    assert error.value.stage == "request-response-binding"


@pytest.mark.parametrize("value", [True, False, -1, 1.5, "1000"])
def test_trusted_verification_time_requires_nonnegative_integer(fixture, value):
    with pytest.raises(audit.AirAuditError) as error:
        verify(fixture, verification_time=value)
    assert error.value.stage == "configuration"


@pytest.mark.parametrize(
    "field",
    [
        "expected_image_digest",
        "expected_system",
        "expected_model",
        "expected_runtime_rpc_url",
        "allowed_platform_measurements",
        "receiver_origin",
        "receiver_sello_public_key",
    ],
)
def test_missing_independent_local_policy_fails_closed(fixture, field):
    policy = copy.deepcopy(fixture.policy)
    del policy[field]
    with pytest.raises(audit.AirAuditError) as error:
        verify(fixture, policy=policy)
    assert error.value.stage == "configuration"
    assert fixture.provider.posts == []


@pytest.mark.parametrize("provider_failure", [False, True])
def test_local_quote_policy_pins_official_verifier_and_restores_environment(
    fixture, monkeypatch, provider_failure
):
    original = {
        "RATLS_ALLOWED_PLATFORM_MEASUREMENTS": "invalid inherited allowlist",
        "PHALA_ATTESTATION_VERIFY_URL": "https://untrusted.example/verify",
        "PHALA_ATTESTATION_ALLOWED_HOSTS": "untrusted.example",
        "PHALA_ATTESTATION_TIMEOUT_SECONDS": "123",
    }
    for key, value in original.items():
        monkeypatch.setenv(key, value)
    if provider_failure:
        fixture.provider.fault_target, fixture.provider.fault = "inference", "reject"
        with pytest.raises(audit.AirAuditError):
            verify(fixture)
    else:
        assert verify(fixture)["ok"] is True
    assert fixture.provider.urls
    assert all(url.startswith("https://cloud-api.phala.com/") for url in fixture.provider.urls)
    assert {key: os.environ.get(key) for key in original} == original


def test_missing_selected_verifier_checkout_is_not_silently_replaced(fixture, tmp_path):
    with pytest.raises(audit.AirAuditError) as error:
        audit.audit_evidence(fixture.sut.bundle, fixture.policy, vita_repo=tmp_path)
    assert error.value.stage == "configuration"
    assert error.value.code == "VITA_VERIFIER_CHECKOUT_REQUIRED"
    assert fixture.provider.posts == []
