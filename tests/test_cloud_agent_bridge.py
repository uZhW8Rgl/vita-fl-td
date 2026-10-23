"""Offline deployed-agent contract tests; fixture crypto is not a live attestation."""

import base64
import copy
import hashlib
import json
import socket
import struct
import time

import cbor2
import httpx
import pytest

from vita_fl_td import cloud_agent_bridge as bridge

UI = "https://ui.example.test"
SCITT = "https://ledger.example.test"
GM = "0x" + "ab" * 20
REGISTRY = "0x" + "cd" * 20
IMAGE = "ghcr.io/example/worker@sha256:" + "ef" * 32
SESSION = "123456789abc"
JOB = "a" * 32


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def publication(kind, tx, evidence_hash):
    return {
        "record_id": sha(f"{kind}:{tx}:{evidence_hash}".encode()),
        "evidence_type": kind,
        "status": "registered-and-receipt-verified",
        "transaction_id": tx,
        "evidence_sha256": evidence_hash,
        "signed_statement_sha256": "2" * 64,
        "transparent_statement_sha256": "3" * 64,
    }


class ScriptedCloud:
    def __init__(self):
        self.calls = []
        self.messages = []
        self.results = []
        self.records = []
        self.mutate_session = lambda session, count: None
        self.mutate_response = lambda response, count: response
        self.scitt_status = 200
        self.mutation_count = 0
        self.mutate_verification = lambda response, count: response
        self.mutate_audit = lambda messages: None
        self.reverification_status = 200
        manifest = {
            2: "model-id",
            3: "round-4",
            5: {1: 31337, 2: bytes.fromhex(GM[2:]), 3: 4, 4: "bafy-model-actual"},
        }
        manifest_raw = cbor2.dumps(manifest, canonical=True)
        compose = {
            "services": {
                "worker": {
                    "image": IMAGE,
                    "environment": {
                        "EXPECTED_GM_STORAGE_ADDRESS": GM,
                        "EXPECTED_DEVICE_REGISTRY_ADDRESS": REGISTRY,
                        "EXPECTED_CHAIN_ID": "31337",
                    },
                }
            }
        }
        import yaml

        self.evidence = cbor2.dumps(
            {
                1: 2,
                2: cbor2.dumps({2: bytes(range(16))}, canonical=True),
                3: cbor2.dumps({6: struct.pack("<14d", *([0.1] * 14)), 7: bytes(14)}, canonical=True),
                7: json.dumps([{"imr": 3, "event": "compose-hash", "event_payload": "00"}]),
                8: json.dumps({"docker_compose_file": yaml.safe_dump(compose)}),
                9: manifest_raw,
                11: b"fixture-session",
                12: bytes.fromhex("ab" * 32),
            },
            canonical=True,
        )
        self.statement = cbor2.dumps(cbor2.CBORTag(18, [b"", {}, self.evidence, b"fixture-signature"]))
        for number, (skill, stage) in enumerate(bridge.STEPS):
            receipt_hash = sha(f"receipt-{number}".encode())
            call_id = sha(f"call-{number}".encode())
            session_hash = sha(f"attestation-{number}".encode())
            session_record = publication("attestation-session", f"1.{number * 2 + 1}", session_hash)
            assessment = {
                "session_id": session_hash,
                "evidence_sha256": session_hash,
                "tls_spki_sha256": "4" * 64,
                "receiver_origin": "https://worker.example.test",
                "assessment_source": "agent-observed-phala-api-result",
                "phala_signed": False,
                "verifier_assessment": {"fixture": True},
            }
            audit = {
                **assessment,
                "transaction_id": session_record["transaction_id"],
                "transparency_record_id": session_record["record_id"],
                "evidence_path": "/remote/not-a-local-path",
            }
            session_record.update(job_id=call_id, verification=assessment)
            tool_record = publication("agent-tool-receipt", f"1.{number * 2 + 2}", receipt_hash)
            tool_record.update(
                job_id=call_id,
                verification={
                    "action": skill,
                    "receiver": "tee-inference",
                    "result_status": "success",
                    "receiver_receipt_sha256": receipt_hash,
                    "attestation_session": audit,
                },
            )
            receipt = {
                "status": "receiver-published-and-scitt-receipt-verified",
                "action": skill,
                "receiver": "tee-inference",
                "call_id": call_id,
                "receiver_receipt_sha256": receipt_hash,
                "transaction_id": tool_record["transaction_id"],
                "transparency_record_id": tool_record["record_id"],
                "attestation_session": audit,
            }
            self.results.append({"ok": True, "skill": skill, "stage": stage, "tool_receipt": receipt})
            self.records.extend([tool_record, session_record])
        self.results[1].update(job_id=JOB, source_index=42, manifest_sha256=sha(manifest_raw))
        self.results[0]["manifest_sha256"] = sha(manifest_raw)
        verified = {
            "bundle_sha256": sha(self.evidence),
            "manifest_sha256": sha(manifest_raw),
            "model_id": "model-id",
            "model_version": "round-4",
            "image_reference": IMAGE,
            "ratls_session_id": self.results[2]["tool_receipt"]["attestation_session"]["session_id"],
            "quote_sha256": "5" * 64,
            "rtmr3": "6" * 96,
            "duration_microseconds": 35,
            "dcap_collateral_verified": True,
            "verification_scope": "fixture-agent-verification",
        }
        final_record = publication("tee-inference-receipt", "1.7", sha(self.evidence))
        final_record["transparent_statement_sha256"] = sha(self.statement)
        public = {
            key: value for key, value in final_record.items() if key not in ("record_id", "evidence_type")
        }
        public["service_url"] = "https://transparency-log:8000"
        self.results[2].update(
            job_id=JOB,
            sample_index=42,
            verification=verified,
            transparency_log=public,
            transparency_record_id=final_record["record_id"],
        )
        final_record.update(
            job_id=JOB,
            verification={
                key: verified[key]
                for key in (
                    "bundle_sha256",
                    "verification_scope",
                    "quote_sha256",
                    "rtmr3",
                    "image_reference",
                )
            },
        )
        self.records.append(final_record)
        self.results[2]["reverification"] = {
            "job_id": JOB,
            "original_evidence_sha256": sha(self.evidence),
            "ratls_session_id": verified["ratls_session_id"],
            "expires_at": int(time.time()) + 120,
        }
        self.records[4]["verification"].update(
            input_sha256=sha(json.dumps({"job_id": JOB}, sort_keys=True, separators=(",", ":")).encode()),
            output_sha256=sha(self.evidence),
        )

    def handle(self, request):
        self.calls.append(request)
        if request.url.host == "ledger.example.test":
            assert request.method == "GET"
            assert request.url.path == "/entries/1.7/statement"
            assert "authorization" not in request.headers
            return httpx.Response(
                self.scitt_status,
                content=self.statement,
                headers={"location": "https://redirect.invalid/secret"},
            )
        assert request.url.host == "ui.example.test"
        assert request.headers["authorization"] == "Basic dXNlcjpwYXNzd29yZA=="
        if request.url.path == "/api/transparency/records":
            assert request.url.query == b"limit=500"
            return httpx.Response(200, json={"records": self.records})
        if request.url.path == f"/api/sessions/{SESSION}/tee-inference/verify":
            assert request.method == "POST"
            if self.reverification_status != 200:
                return httpx.Response(self.reverification_status, json={"detail": "safe error"})
            body = json.loads(request.content)
            assert set(body) == {"job_id", "evidence_base64"}
            assert body["job_id"] == JOB
            raw = base64.b64decode(body["evidence_base64"], validate=True)
            name, code = bridge.MUTATION_CODES[self.mutation_count]
            assert (raw == self.evidence) == name.startswith("unmodified")
            reply = {
                "ok": True,
                "accepted": code == "ACCEPTED",
                "code": code,
                "execution_mode": "cloud-agent",
                **self.results[2]["reverification"],
                "candidate_evidence_sha256": sha(raw),
                "elapsed_seconds": 0.01,
                "audit_event_id": f"{self.mutation_count + 1:032x}",
            }
            reply = self.mutate_verification(reply, self.mutation_count)
            self.messages.append(
                {
                    "role": "assistant",
                    "content": "verification audit",
                    "events": [
                        {
                            "type": "verification",
                            "label": "verify_tee_inference_evidence",
                            "detail": json.dumps(reply),
                        }
                    ],
                }
            )
            self.mutation_count += 1
            return httpx.Response(200, json=reply)
        if request.url.path == f"/api/sessions/{SESSION}":
            assert request.method == "GET"
            messages = copy.deepcopy(self.messages)
            self.mutate_audit(messages)
            return httpx.Response(200, json={"session": {"id": SESSION, "busy": False, "messages": messages}})
        body = json.loads(request.content)
        if request.url.path == "/api/sessions":
            assert body == {}
            assert not self.messages
        elif request.url.path == "/api/chat":
            position = len(self.messages) // 2
            assert body == {"session_id": SESSION, "message": bridge.STEPS[position][0]}
            self.messages.extend(
                [
                    {"role": "user", "content": body["message"]},
                    {
                        "role": "assistant",
                        "content": "unused prose",
                        "events": [
                            {
                                "type": "tool",
                                "label": body["message"],
                                "detail": json.dumps(self.results[position]),
                            }
                        ],
                    },
                ]
            )
        else:
            raise AssertionError("unexpected cloud path")
        session = {"id": SESSION, "busy": False, "messages": copy.deepcopy(self.messages)}
        self.mutate_session(session, len(self.messages) // 2)
        response = httpx.Response(200, json={"session": session})
        return self.mutate_response(response, len(self.messages) // 2)


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("test attempted a real network connection")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)


@pytest.fixture
def payload(tmp_path, monkeypatch):
    credentials = tmp_path / "netrc"
    credentials.write_text("machine ui.example.test login user password password\n")
    credentials.chmod(0o600)
    monkeypatch.setenv("NETRC", str(credentials))
    return {
        "output_directory": str(tmp_path / "results"),
        "index": None,
        "manipulation": False,
        "timeout_seconds": 60,
        "expected_image_digest": IMAGE,
        "expected_system": {"chain_id": 31337, "gm_storage": GM, "device_registry": REGISTRY},
        "expected_model": {"model_round": 4, "model": "bafy-model-actual"},
    }


def execute(payload, cloud, **kwargs):
    with httpx.Client(transport=httpx.MockTransport(cloud.handle)) as ui:
        with httpx.Client(transport=httpx.MockTransport(cloud.handle)) as scitt:
            return bridge.run(
                payload, agent_url=UI, scitt_url=SCITT, ui_client=ui, scitt_client=scitt, **kwargs
            )


def test_real_workflow_contract_and_hash_bound_provenance(payload):
    cloud = ScriptedCloud()
    result = execute(payload, cloud)
    assert result["ok"] is True
    assert result["execution_mode"] == "cloud-agent"
    assert result["agent_session_id"] == SESSION
    assert result["agent_url"] == UI
    assert result["sample_index"] == 42  # Random remote selection, never silently index zero.
    assert result["model_provenance"] == {
        "chain_id": 31337,
        "gm_storage": GM,
        "round": 4,
        "model_cid": "bafy-model-actual",
    }
    assert result["mutation_checks"] == []
    assert len(result["records"]) == 7
    assert len(result["tool_steps"]) == 3
    assert len(cloud.calls) == 6
    assert "local-authenticated-record-and-ledger-hash-binding" in result["verification_boundary"]
    from pathlib import Path

    output = Path(payload["output_directory"])
    assert json.loads((output / "cloud-agent.json").read_text()) == result
    observations = (output / "cloud-agent-steps.jsonl").read_text()
    assert len(observations.splitlines()) == 6
    assert "unused prose" not in observations
    assert "/remote/not-a-local-path" not in json.dumps(result)


@pytest.mark.parametrize(
    "change",
    [
        {"index": 0},
        {"index": 5},
        {"timeout_seconds": 0},
        {"timeout_seconds": float("nan")},
        {"expected_image_digest": "latest"},
    ],
)
def test_unsupported_request_fails_before_any_mutation(payload, change):
    cloud = ScriptedCloud()
    payload.update(change)
    with pytest.raises(bridge.BridgeError):
        execute(payload, cloud)
    assert cloud.calls == []


@pytest.mark.parametrize(
    "case", ["session", "history", "duplicate", "missing", "error", "wrong-label", "busy"]
)
def test_session_or_event_corruption_rejected(payload, case):
    cloud = ScriptedCloud()

    def corrupt(session, count):
        if count != 2:
            return
        events = session["messages"][-1]["events"]
        if case == "session":
            session["id"] = "0" * 12
        elif case == "history":
            session["messages"][0]["content"] = "changed-history"
        elif case == "duplicate":
            events.append(copy.deepcopy(events[0]))
        elif case == "missing":
            events.clear()
        elif case == "error":
            events[0] = {"type": "error", "detail": "TOP-SECRET arbitrary server error"}
        elif case == "wrong-label":
            events[0]["label"] = bridge.STEPS[0][0]
        elif case == "busy":
            session["busy"] = True

    cloud.mutate_session = corrupt
    with pytest.raises(bridge.BridgeError) as error:
        execute(payload, cloud)
    assert "TOP-SECRET" not in str(error.value)
    assert len(cloud.calls) == 3


@pytest.mark.parametrize("field,value", [("ok", False), ("ok", 1), ("stage", "wrong"), ("skill", "wrong")])
def test_http_200_tool_failure_rejected(payload, field, value):
    cloud = ScriptedCloud()
    cloud.results[0][field] = value
    with pytest.raises(bridge.BridgeError):
        execute(payload, cloud)
    assert len(cloud.calls) == 2


@pytest.mark.parametrize(
    "case",
    [
        "missing-tool-receipt",
        "wrong-receiver",
        "wrong-action",
        "wrong-status",
        "missing-record",
        "duplicate-record",
        "receipt-hash",
        "txid",
        "denied",
        "missing-session",
        "session-record",
        "final-record",
        "job",
        "sample",
        "sello-input",
        "sello-output",
        "manifest",
    ],
)
def test_sello_and_final_record_binding_required(payload, case):
    cloud = ScriptedCloud()
    receipt = cloud.results[0]["tool_receipt"]
    if case == "missing-tool-receipt":
        del cloud.results[0]["tool_receipt"]
    elif case == "wrong-receiver":
        receipt["receiver"] = "another-service"
    elif case == "wrong-action":
        receipt["action"] = bridge.STEPS[1][0]
    elif case == "wrong-status":
        receipt["status"] = "not-verified"
    elif case == "missing-record":
        del cloud.records[0]
    elif case == "duplicate-record":
        cloud.records.append(copy.deepcopy(cloud.records[0]))
    elif case == "receipt-hash":
        receipt["receiver_receipt_sha256"] = "0" * 64
    elif case == "txid":
        receipt["transaction_id"] = "9.9"
    elif case == "denied":
        cloud.records[0]["verification"]["result_status"] = "denied"
    elif case == "missing-session":
        del receipt["attestation_session"]
    elif case == "session-record":
        cloud.records[1]["verification"]["session_id"] = "0" * 64
    elif case == "final-record":
        cloud.records[-1]["verification"]["bundle_sha256"] = "0" * 64
    elif case == "job":
        cloud.results[-1]["job_id"] = "b" * 32
    elif case == "sample":
        cloud.results[-1]["sample_index"] = 0
    elif case == "sello-input":
        cloud.records[4]["verification"]["input_sha256"] = "0" * 64
    elif case == "sello-output":
        cloud.records[4]["verification"]["output_sha256"] = "0" * 64
    elif case == "manifest":
        cloud.results[0]["manifest_sha256"] = "0" * 64
    with pytest.raises(bridge.BridgeError):
        execute(payload, cloud)
    assert not any(call.url.host == "ledger.example.test" for call in cloud.calls)


@pytest.mark.parametrize(
    "case", ["envelope", "payload", "chain", "gm", "registry", "round", "cid", "image", "dcap"]
)
def test_ledger_bytes_and_published_provenance_are_independent(payload, case):
    cloud = ScriptedCloud()
    if case == "envelope":
        cloud.statement += b"changed"
    elif case == "payload":
        cloud.statement = cbor2.dumps([b"", {}, b"different evidence", b"fixture"])
        cloud.results[-1]["transparency_log"]["transparent_statement_sha256"] = sha(cloud.statement)
        cloud.records[-1]["transparent_statement_sha256"] = sha(cloud.statement)
    elif case == "chain":
        payload["expected_system"]["chain_id"] += 1
    elif case == "gm":
        payload["expected_system"]["gm_storage"] = REGISTRY
    elif case == "registry":
        payload["expected_system"]["device_registry"] = GM
    elif case == "round":
        payload["expected_model"]["model_round"] += 1
    elif case == "cid":
        payload["expected_model"]["model"] = "bafy-model-wrong"
    elif case == "image":
        payload["expected_image_digest"] = "sha256:" + "0" * 64
    elif case == "dcap":
        cloud.results[-1]["verification"]["dcap_collateral_verified"] = False
    with pytest.raises(bridge.BridgeError):
        execute(payload, cloud)
    assert cloud.calls[-1].url.host == "ledger.example.test"


@pytest.mark.parametrize("status", [302, 401, 500])
def test_http_failure_bodies_and_redirects_are_not_used(payload, status):
    cloud = ScriptedCloud()
    cloud.mutate_response = lambda response, count: httpx.Response(
        status,
        content=b"TOP-SECRET",
        headers={"location": "https://secret.invalid"},
    )
    with pytest.raises(bridge.BridgeError) as error:
        execute(payload, cloud)
    assert len(cloud.calls) == 1
    assert "TOP-SECRET" not in str(error.value)


def test_scitt_redirect_not_followed(payload):
    cloud = ScriptedCloud()
    cloud.scitt_status = 302
    with pytest.raises(bridge.BridgeError, match="HTTP 302"):
        execute(payload, cloud)
    assert len(cloud.calls) == 6


def test_response_limit(payload, monkeypatch):
    cloud = ScriptedCloud()
    monkeypatch.setattr(bridge, "MAX_JSON", 10)
    with pytest.raises(bridge.BridgeError, match="size limit"):
        execute(payload, cloud)
    assert len(cloud.calls) == 1


def test_deadline_is_shared_across_steps(payload, monkeypatch):
    cloud = ScriptedCloud()
    clock = [0.0]
    monkeypatch.setattr(bridge.time, "monotonic", lambda: clock[0])
    cloud.mutate_response = lambda response, count: clock.__setitem__(0, 61) or response
    with pytest.raises(bridge.BridgeError, match="deadline"):
        execute(payload, cloud)
    assert len(cloud.calls) == 1


def test_default_netrc_credentials_cannot_authenticate_another_host(payload, monkeypatch, tmp_path):
    credentials = tmp_path / "default-netrc"
    credentials.write_text("default login user password password\n")
    monkeypatch.setenv("NETRC", str(credentials))
    cloud = ScriptedCloud()
    with pytest.raises(bridge.BridgeError, match="explicit credentials"):
        execute(payload, cloud)
    assert cloud.calls == []


@pytest.mark.parametrize("development", [False, True])
def test_separate_client_tls_and_proxy_configuration(payload, monkeypatch, development):
    cloud = ScriptedCloud()
    factory_calls = []
    client_class = httpx.Client

    def factory(**kwargs):
        factory_calls.append(kwargs)
        return client_class(**kwargs, transport=httpx.MockTransport(cloud.handle))

    monkeypatch.setattr(bridge.httpx, "Client", factory)
    if development:
        with pytest.raises(bridge.BridgeError, match="Unverified SCITT TLS"):
            bridge.run(payload, agent_url=UI, scitt_url=SCITT, scitt_development=True)
        assert factory_calls == []
        return
    bridge.run(payload, agent_url=UI, scitt_url=SCITT, scitt_development=development)
    import ssl

    assert len(factory_calls) == 2
    for options in factory_calls:
        assert isinstance(options["verify"], ssl.SSLContext)
        assert options["verify"].verify_mode == ssl.CERT_REQUIRED
        assert options["verify"].check_hostname
        assert options["trust_env"] is False and options["follow_redirects"] is False


def test_cli_enforces_absolute_wall_deadline(payload, monkeypatch, capsys):
    import io
    import sys
    import time
    from types import SimpleNamespace

    payload["timeout_seconds"] = 0.02
    monkeypatch.setattr(sys, "argv", ["bridge", "--agent-url", UI, "--scitt-url", SCITT])
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(json.dumps(payload).encode())))

    def stalled(*args, **kwargs):
        time.sleep(0.5)
        raise AssertionError("deadline did not interrupt the operation")

    monkeypatch.setattr(bridge, "run", stalled)
    assert bridge.main() == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert "overall execution deadline exceeded" in output.err


def test_cloud_mutations_use_original_context_and_audited_remote_verifier(payload):
    cloud = ScriptedCloud()
    payload["manipulation"] = True
    result = execute(payload, cloud)
    assert [check["name"] for check in result["mutation_checks"]] == [
        name for name, _ in bridge.MUTATION_CODES
    ]
    assert all(check["passed"] for check in result["mutation_checks"])
    assert cloud.mutation_count == 7
    assert result["evaluation_seconds"] >= result["total_seconds"]
    assert len(cloud.calls) == 14
    for call in cloud.calls[6:13]:
        assert call.url.path == f"/api/sessions/{SESSION}/tee-inference/verify"
        assert set(json.loads(call.content)) == {"job_id", "evidence_base64"}
    assert cloud.calls[-1].method == "GET"
    assert len(result["records"]) == 7  # Rechecks never invent Sello receipts.


@pytest.mark.parametrize("fault", ["missing", "expired", "wrong-job", "wrong-original", "wrong-session"])
def test_mutations_require_original_live_context(payload, fault):
    cloud = ScriptedCloud()
    payload["manipulation"] = True
    if fault == "missing":
        del cloud.results[-1]["reverification"]
    else:
        context = cloud.results[-1]["reverification"]
        key, value = {
            "expired": ("expires_at", 0),
            "wrong-job": ("job_id", "b" * 32),
            "wrong-original": ("original_evidence_sha256", "0" * 64),
            "wrong-session": ("ratls_session_id", "0" * 64),
        }[fault]
        context[key] = value
    with pytest.raises(bridge.BridgeError, match="context unavailable"):
        execute(payload, cloud)
    assert cloud.mutation_count == 0


@pytest.mark.parametrize("fault", ["ok", "hash", "job", "session", "code", "accepted", "duplicate-audit"])
def test_remote_reverification_must_bind_response_and_original_context(payload, fault):
    cloud = ScriptedCloud()
    payload["manipulation"] = True

    def corrupt(reply, number):
        if number == 1:
            key, value = {
                "ok": ("ok", False),
                "hash": ("candidate_evidence_sha256", "0" * 64),
                "job": ("job_id", "0" * 32),
                "session": ("ratls_session_id", "0" * 64),
                "code": ("code", "VERIFIER_UNAVAILABLE"),
                "accepted": ("accepted", True),
                "duplicate-audit": ("audit_event_id", f"{1:032x}"),
            }[fault]
            reply[key] = value
        return reply

    cloud.mutate_verification = corrupt
    with pytest.raises(bridge.BridgeError):
        execute(payload, cloud)
    assert cloud.mutation_count == 2


@pytest.mark.parametrize("status", [410, 422, 503])
def test_expiry_parser_and_infrastructure_errors_are_never_mutation_passes(payload, status):
    cloud = ScriptedCloud()
    cloud.reverification_status = status
    payload["manipulation"] = True
    with pytest.raises(bridge.BridgeError, match=f"HTTP {status}"):
        execute(payload, cloud)


def test_unexpected_acceptance_is_reported_as_failed_mutation(payload):
    cloud = ScriptedCloud()
    payload["manipulation"] = True

    def accepts_tamper(reply, number):
        if number == 1:
            reply.update(accepted=True, code="ACCEPTED")
        return reply

    cloud.mutate_verification = accepts_tamper
    result = execute(payload, cloud)
    assert result["mutation_checks"][1]["passed"] is False
    assert result["mutation_checks"][1]["actual"] == "ACCEPTED"
    assert result["mutation_checks"][-1]["passed"] is True


@pytest.mark.parametrize("position", [0, 6])
def test_both_original_controls_must_accept(payload, position):
    cloud = ScriptedCloud()
    payload["manipulation"] = True

    def rejected_control(reply, number):
        if number == position:
            reply.update(accepted=False, code="REQUEST_MISMATCH")
        return reply

    cloud.mutate_verification = rejected_control
    with pytest.raises(bridge.BridgeError, match="positive control"):
        execute(payload, cloud)


@pytest.mark.parametrize("fault", ["missing", "changed", "history", "fake-tool"])
def test_agent_audit_readback_must_match_actual_reverification_results(payload, fault):
    cloud = ScriptedCloud()
    payload["manipulation"] = True

    def corrupt(messages):
        if fault == "missing":
            messages.pop()
        elif fault == "changed":
            messages[-1]["events"][0]["detail"] = "{}"
        elif fault == "history":
            messages[0]["content"] = "changed"
        elif fault == "fake-tool":
            messages[-1]["events"][0]["type"] = "tool"

    cloud.mutate_audit = corrupt
    with pytest.raises(bridge.BridgeError, match="audit"):
        execute(payload, cloud)
