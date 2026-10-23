"""Drive the deployed agent and optionally reverify its published evidence locally."""

from __future__ import annotations

import argparse
import base64
import contextlib
import copy
import hashlib
import io
import json
import math
import netrc
import os
import re
import signal
import struct
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

import cbor2
import httpx
import yaml

from .tls import client_context, scitt_context

STEPS = (
    ("fetch_latest_verified_tee_model_bundle", "verified-model-ready"),
    ("generate_random_tee_chestmnist_image", "tee-query-ready"),
    ("run_and_verify_tee_inference", "verified-and-transparency-logged"),
)
MAX_JSON = 8 * 1024 * 1024
MAX_STATEMENT = 16 * 1024 * 1024
BOUNDARY = "deployed-agent-full-verification; local-authenticated-record-and-ledger-hash-binding"


class BridgeError(RuntimeError):
    def __init__(self, stage, message):
        self.stage = stage
        super().__init__(f"cloud-agent {stage}: {message}")


def require(condition, stage, message):
    if not condition:
        raise BridgeError(stage, message)


def origin(value, stage="configuration"):
    require(isinstance(value, str), stage, "HTTPS origin required")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        raise BridgeError(stage, "invalid HTTPS origin") from None
    require(
        parsed.scheme == "https"
        and parsed.hostname
        and not parsed.username
        and not parsed.password
        and parsed.path in ("", "/")
        and not parsed.query
        and not parsed.fragment
        and not any(ord(char) <= 32 or ord(char) >= 127 for char in value)
        and (port is None or 1 <= port <= 65535),
        stage,
        "origin-only HTTPS URL required",
    )
    return str(httpx.URL(value)).rstrip("/")


def digest(value, stage):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value), stage, "invalid SHA256")
    return value


def transaction(value, stage):
    require(
        isinstance(value, str) and re.fullmatch(r"[1-9][0-9]*\.[1-9][0-9]*", value),
        stage,
        "invalid SCITT transaction",
    )
    return value


def image_digest(value, stage):
    require(isinstance(value, str), stage, "image digest required")
    match = re.fullmatch(r"(?:[^\s@]+@)?sha256:([0-9a-f]{64})", value)
    require(match is not None, stage, "immutable image digest required")
    return match[1]


def _json(raw, stage):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    try:
        return json.loads(
            raw, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError())
        )
    except (ValueError, UnicodeError, RecursionError):
        raise BridgeError(stage, "invalid JSON response") from None


def _cbor(raw, stage):
    require(isinstance(raw, bytes), stage, "CBOR bytes required")
    try:
        stream = io.BytesIO(raw)
        value = cbor2.CBORDecoder(stream).decode()
        require(stream.read(1) == b"", stage, "trailing CBOR bytes")
        return value
    except (ValueError, TypeError, EOFError, RecursionError, cbor2.CBORDecodeError):
        raise BridgeError(stage, "invalid CBOR evidence") from None


def _credentials(agent_url):
    path = os.environ.get("NETRC")
    require(bool(path), "configuration", "NETRC must select host-specific UI credentials")
    try:
        # .authenticators() would accept a default entry for an unintended host.
        credentials = netrc.netrc(path).hosts.get(urlsplit(agent_url).hostname)
    except (OSError, netrc.NetrcParseError):
        raise BridgeError("configuration", "cannot read NETRC credentials") from None
    require(
        credentials and credentials[0] and credentials[2],
        "configuration",
        "NETRC has no explicit credentials for the UI host",
    )
    return httpx.BasicAuth(credentials[0], credentials[2])


class _Requests:
    def __init__(self, seconds):
        self.deadline = time.monotonic() + seconds

    def remaining(self, stage):
        remaining = self.deadline - time.monotonic()
        require(remaining > 0, stage, "deadline exceeded")
        return remaining

    def read(self, client, method, url, stage, *, auth=None, payload=None, binary=False):
        limit = MAX_STATEMENT if binary else MAX_JSON
        try:
            with client.stream(
                method, url, json=payload, auth=auth, follow_redirects=False, timeout=self.remaining(stage)
            ) as response:
                require(response.status_code == 200, stage, f"HTTP {response.status_code}")
                raw = bytearray()
                for chunk in response.iter_bytes(chunk_size=65536):
                    self.remaining(stage)
                    raw.extend(chunk)
                    require(len(raw) <= limit, stage, "response size limit exceeded")
                self.remaining(stage)
        except (httpx.HTTPError, OSError):
            raise BridgeError(stage, "HTTP transport failed") from None
        return bytes(raw) if binary else _json(raw, stage)


def _session(response, stage, session_id=None):
    require(
        isinstance(response, dict) and isinstance(response.get("session"), dict), stage, "missing session"
    )
    session = response["session"]
    require(
        isinstance(session.get("id"), str) and re.fullmatch(r"[0-9a-f]{12}", session["id"]),
        stage,
        "invalid session identifier",
    )
    require(session_id is None or session["id"] == session_id, stage, "session changed")
    require(
        session.get("busy") is False and isinstance(session.get("messages"), list),
        stage,
        "session incomplete",
    )
    return session


def _tool(session, previous, skill, expected_stage):
    messages = session["messages"]
    require(
        len(messages) == len(previous) + 2 and messages[:-2] == previous,
        skill,
        "unexpected or changed session history",
    )
    require(messages[-2] == {"role": "user", "content": skill}, skill, "unexpected user message")
    assistant = messages[-1]
    require(
        isinstance(assistant, dict) and assistant.get("role") == "assistant",
        skill,
        "missing new assistant response",
    )
    events = assistant.get("events")
    require(
        isinstance(events, list)
        and len(events) == 1
        and isinstance(events[0], dict)
        and events[0].get("type") == "tool"
        and events[0].get("label") == skill,
        skill,
        "missing, duplicate, unexpected or failed tool event",
    )
    detail = events[0].get("detail")
    require(isinstance(detail, str), skill, "tool detail must be JSON text")
    result = _json(detail, skill)
    require(
        isinstance(result, dict)
        and result.get("ok") is True
        and result.get("skill") == skill
        and result.get("stage") == expected_stage,
        skill,
        "tool did not report expected success",
    )
    receipt = result.get("tool_receipt")
    require(
        isinstance(receipt, dict)
        and receipt.get("status") == "receiver-published-and-scitt-receipt-verified"
        and receipt.get("action") == skill
        and receipt.get("receiver") == "tee-inference",
        skill,
        "missing verified Sello tool receipt",
    )
    return result


def _record(records, record_id, evidence_type, tx, evidence_hash, stage):
    digest(record_id, stage)
    digest(evidence_hash, stage)
    transaction(tx, stage)
    matching = [item for item in records if isinstance(item, dict) and item.get("record_id") == record_id]
    require(len(matching) == 1, stage, "missing or duplicate transparency record")
    record = matching[0]
    expected_id = hashlib.sha256(f"{evidence_type}:{tx}:{evidence_hash}".encode()).hexdigest()
    require(
        record_id == expected_id
        and record.get("evidence_type") == evidence_type
        and record.get("transaction_id") == tx
        and record.get("evidence_sha256") == evidence_hash
        and record.get("status") == "registered-and-receipt-verified",
        stage,
        "transparency record binding mismatch",
    )
    digest(record.get("signed_statement_sha256"), stage)
    digest(record.get("transparent_statement_sha256"), stage)
    return record


def _record_summary(record):
    return {
        key: record[key]
        for key in (
            "record_id",
            "evidence_type",
            "transaction_id",
            "evidence_sha256",
            "signed_statement_sha256",
            "transparent_statement_sha256",
        )
    }


def _check_records(records, results):
    stage = "transparency-records"
    require(isinstance(records, list) and len(records) <= 500, stage, "invalid record list")
    selected, used = [], set()
    for (skill, _), result in zip(STEPS, results):
        receipt = result["tool_receipt"]
        record = _record(
            records,
            receipt.get("transparency_record_id"),
            "agent-tool-receipt",
            receipt.get("transaction_id"),
            receipt.get("receiver_receipt_sha256"),
            stage,
        )
        require(record["record_id"] not in used, stage, "tool receipt reused")
        used.add(record["record_id"])
        check = record.get("verification")
        require(
            isinstance(check, dict)
            and check.get("action") == skill
            and check.get("receiver") == "tee-inference"
            and check.get("result_status") == "success"
            and check.get("receiver_receipt_sha256") == receipt["receiver_receipt_sha256"]
            and record.get("job_id") == digest(receipt.get("call_id"), stage),
            stage,
            "Sello record does not match successful tool call",
        )
        if skill == STEPS[-1][0]:
            final_verification = result.get("verification")
            expected_input = json.dumps(
                {"job_id": result.get("job_id")}, sort_keys=True, separators=(",", ":")
            ).encode()
            require(
                isinstance(final_verification, dict)
                and check.get("output_sha256") == final_verification.get("bundle_sha256")
                and check.get("input_sha256") == hashlib.sha256(expected_input).hexdigest(),
                stage,
                "Sello receipt does not bind the inference job and output",
            )
        audit = receipt.get("attestation_session")
        require(
            isinstance(audit, dict) and check.get("attestation_session") == audit,
            stage,
            "missing or mismatched attestation session",
        )
        session_hash = digest(audit.get("session_id"), stage)
        require(audit.get("evidence_sha256") == session_hash, stage, "attestation evidence hash mismatch")
        session_record = _record(
            records,
            audit.get("transparency_record_id"),
            "attestation-session",
            audit.get("transaction_id"),
            session_hash,
            stage,
        )
        assessment = session_record.get("verification")
        require(
            isinstance(assessment, dict)
            and session_record.get("job_id") == receipt["call_id"]
            and all(
                assessment.get(key) == audit.get(key)
                for key in (
                    "session_id",
                    "evidence_sha256",
                    "tls_spki_sha256",
                    "receiver_origin",
                    "assessment_source",
                    "phala_signed",
                    "verifier_assessment",
                )
            ),
            stage,
            "attestation record does not match tool session",
        )
        selected.extend([_record_summary(record), _record_summary(session_record)])
    final = results[-1]
    verification, publication = final.get("verification"), final.get("transparency_log")
    require(
        isinstance(verification, dict) and isinstance(publication, dict), stage, "missing final verification"
    )
    bundle_hash = digest(verification.get("bundle_sha256"), stage)
    require(
        results[0].get("manifest_sha256")
        == results[1].get("manifest_sha256")
        == verification.get("manifest_sha256"),
        stage,
        "model changed between tool steps",
    )
    require(
        publication.get("status") == "registered-and-receipt-verified"
        and publication.get("evidence_sha256") == bundle_hash
        and verification.get("ratls_session_id")
        == final["tool_receipt"]["attestation_session"]["session_id"],
        stage,
        "final evidence or session mismatch",
    )
    final_record = _record(
        records,
        final.get("transparency_record_id"),
        "tee-inference-receipt",
        publication.get("transaction_id"),
        bundle_hash,
        stage,
    )
    require(
        final_record.get("job_id") == final.get("job_id")
        and all(
            final_record.get(key) == publication.get(key)
            for key in ("signed_statement_sha256", "transparent_statement_sha256")
        )
        and isinstance(final_record.get("verification"), dict)
        and all(
            final_record["verification"].get(key) == verification.get(key)
            for key in ("bundle_sha256", "verification_scope", "quote_sha256", "rtmr3", "image_reference")
        ),
        stage,
        "final transparency record mismatch",
    )
    selected.append(_record_summary(final_record))
    return selected


def _provenance(statement, final, payload):
    stage = "published-evidence"
    publication, verified = final["transparency_log"], final["verification"]
    require(
        hashlib.sha256(statement).hexdigest() == publication["transparent_statement_sha256"],
        stage,
        "SCITT statement hash mismatch",
    )
    cose = _cbor(statement, stage)
    if isinstance(cose, cbor2.CBORTag):
        require(cose.tag == 18, stage, "expected COSE Sign1")
        cose = cose.value
    require(
        isinstance(cose, (list, tuple)) and len(cose) == 4 and isinstance(cose[2], bytes),
        stage,
        "invalid COSE Sign1 payload",
    )
    evidence = cose[2]
    require(
        hashlib.sha256(evidence).hexdigest() == verified["bundle_sha256"] == publication["evidence_sha256"],
        stage,
        "published evidence hash mismatch",
    )
    bundle = _cbor(evidence, stage)
    require(isinstance(bundle, dict) and isinstance(bundle.get(9), bytes), stage, "missing evidence manifest")
    manifest = _cbor(bundle[9], stage)
    require(
        isinstance(manifest, dict) and isinstance(manifest.get(5), dict), stage, "missing model provenance"
    )
    provenance = manifest[5]
    require(
        type(provenance.get(1)) is int
        and provenance[1] > 0
        and isinstance(provenance.get(2), bytes)
        and len(provenance[2]) == 20
        and type(provenance.get(3)) is int
        and provenance[3] >= 0
        and isinstance(provenance.get(4), str)
        and 0 < len(provenance[4]) <= 256,
        stage,
        "invalid published model provenance",
    )
    system, model = payload["expected_system"], payload["expected_model"]
    require(
        provenance[1] == system["chain_id"]
        and "0x" + provenance[2].hex() == system["gm_storage"].lower()
        and provenance[3] == model["model_round"]
        and provenance[4] == model["model"],
        stage,
        "published provenance differs from scenario chain or finalized model",
    )
    require(
        manifest.get(3) == verified.get("model_version") == f"round-{provenance[3]}"
        and manifest.get(2) == verified.get("model_id")
        and hashlib.sha256(bundle[9]).hexdigest() == verified.get("manifest_sha256"),
        stage,
        "manifest differs from agent verification",
    )
    # These values are read from the exact published bundle, not filled from
    # local expectations. The agent already verified their measured binding.
    app = _json(bundle.get(8), stage)
    require(
        isinstance(app, dict) and isinstance(app.get("docker_compose_file"), str),
        stage,
        "missing published application configuration",
    )
    try:
        compose = yaml.safe_load(app["docker_compose_file"])
    except (yaml.YAMLError, RecursionError):
        raise BridgeError(stage, "invalid published Compose") from None
    services = compose.get("services") if isinstance(compose, dict) else None
    require(isinstance(services, dict) and len(services) == 1, stage, "unexpected published services")
    service = next(iter(services.values()))
    require(
        isinstance(service, dict) and isinstance(service.get("environment"), dict),
        stage,
        "missing published environment",
    )
    env = service["environment"]
    require(
        str(env.get("EXPECTED_DEVICE_REGISTRY_ADDRESS", "")).lower() == system["device_registry"].lower()
        and str(env.get("EXPECTED_GM_STORAGE_ADDRESS", "")).lower() == system["gm_storage"].lower()
        and str(env.get("EXPECTED_CHAIN_ID")) == str(system["chain_id"]),
        stage,
        "published contract policy differs from scenario",
    )
    require(
        image_digest(service.get("image"), stage)
        == image_digest(payload["expected_image_digest"], stage)
        == image_digest(verified.get("image_reference"), stage),
        stage,
        "published image differs from policy",
    )
    return {
        "chain_id": provenance[1],
        "gm_storage": "0x" + provenance[2].hex(),
        "round": provenance[3],
        "model_cid": provenance[4],
    }


MUTATION_CODES = (
    ("unmodified", "ACCEPTED"),
    ("changed_response", "RESPONSE_HASH_MISMATCH"),
    ("changed_request", "REQUEST_MISMATCH"),
    ("changed_event_log", "RTMR3_MISMATCH"),
    ("changed_compose", "COMPOSE_HASH_MISMATCH"),
    ("changed_session", "SESSION_MISMATCH"),
    ("unmodified_after", "ACCEPTED"),
)


def _mutation_candidates(statement, final):
    stage = "manipulation-prepare"
    cose = _cbor(statement, stage)
    if isinstance(cose, cbor2.CBORTag):
        cose = cose.value
    raw = cose[2]
    bundle = _cbor(raw, stage)
    require(
        bundle.get(1) == 2 and isinstance(bundle.get(12), bytes) and len(bundle[12]) == 32,
        stage,
        "mutation evaluation requires original AIR v2 evidence",
    )
    response_bundle = copy.deepcopy(bundle)
    response = _cbor(bundle[3], stage)
    probabilities = list(struct.unpack("<14d", response[6]))
    probabilities[0] = 0.25 if probabilities[0] != 0.25 else 0.75
    response[6] = struct.pack("<14d", *probabilities)
    response[7] = bytes(int(value >= 0.5) for value in probabilities)
    response_bundle[3] = cbor2.dumps(response, canonical=True)
    request_bundle = copy.deepcopy(bundle)
    request = _cbor(bundle[2], stage)
    require(isinstance(request.get(2), bytes) and len(request[2]) == 16, stage, "invalid original request id")
    request[2] = bytes([request[2][0] ^ 1]) + request[2][1:]
    request_bundle[2] = cbor2.dumps(request, canonical=True)
    event_bundle = copy.deepcopy(bundle)
    log = _json(bundle[7], stage)
    events = log if isinstance(log, list) else log.get("events") if isinstance(log, dict) else None
    require(isinstance(events, list), stage, "invalid original event log")
    candidates = [event for event in events if isinstance(event, dict) and event.get("imr") == 3]
    require(bool(candidates), stage, "original evidence has no RTMR3 event")
    events.append(copy.deepcopy(candidates[-1]))
    event_bundle[7] = json.dumps(log)
    compose_bundle = copy.deepcopy(bundle)
    app = _json(bundle[8], stage)
    image = final["verification"]["image_reference"]
    require(image in app["docker_compose_file"], stage, "original image absent from Compose")
    altered_image = image[:-1] + ("0" if image[-1] != "0" else "1")
    app["docker_compose_file"] = app["docker_compose_file"].replace(image, altered_image)
    compose_bundle[8] = json.dumps(app)
    session_bundle = copy.deepcopy(bundle)
    session_bundle[12] = bytes([bundle[12][0] ^ 1]) + bundle[12][1:]
    return [
        raw,
        *(
            cbor2.dumps(value, canonical=True)
            for value in (
                response_bundle,
                request_bundle,
                event_bundle,
                compose_bundle,
                session_bundle,
            )
        ),
        raw,
    ]


def _remote_mutations(requests, ui, auth, agent_url, session_id, previous, final, statement, observe):
    stage = "manipulation-prepare"
    context = final.get("reverification")
    require(
        isinstance(context, dict)
        and context.get("job_id") == final["job_id"]
        and context.get("original_evidence_sha256") == final["verification"]["bundle_sha256"]
        and context.get("ratls_session_id") == final["verification"]["ratls_session_id"]
        and type(context.get("expires_at")) is int
        and context["expires_at"] > time.time(),
        stage,
        "original agent re-verification context unavailable or expired",
    )
    checks, replies = [], []
    for (name, expected), candidate in zip(MUTATION_CODES, _mutation_candidates(statement, final)):
        stage = "manipulation-" + name
        started = time.monotonic()
        response = requests.read(
            ui,
            "POST",
            agent_url + f"/api/sessions/{session_id}/tee-inference/verify",
            stage,
            auth=auth,
            payload={
                "job_id": final["job_id"],
                "evidence_base64": base64.b64encode(candidate).decode("ascii"),
            },
        )
        require(
            isinstance(response, dict)
            and response.get("ok") is True
            and response.get("execution_mode") == "cloud-agent"
            and type(response.get("accepted")) is bool
            and response.get("code") in {code for _, code in MUTATION_CODES}
            and response["accepted"] == (response["code"] == "ACCEPTED")
            and all(response.get(key) == value for key, value in context.items())
            and response.get("candidate_evidence_sha256") == hashlib.sha256(candidate).hexdigest()
            and isinstance(response.get("audit_event_id"), str)
            and re.fullmatch(r"[0-9a-f]{32}", response["audit_event_id"]),
            stage,
            "invalid or unbound agent re-verification response",
        )
        require(
            response["audit_event_id"] not in {reply["audit_event_id"] for reply in replies},
            stage,
            "re-verification audit event reused",
        )
        check = {
            "name": name,
            "expected": expected,
            "actual": response["code"],
            "passed": response["code"] == expected,
            "elapsed_seconds": time.monotonic() - started,
            "execution_mode": "cloud-agent",
            "audit_event_id": response["audit_event_id"],
            "original_evidence_sha256": context["original_evidence_sha256"],
            "candidate_evidence_sha256": response["candidate_evidence_sha256"],
        }
        observe(stage, **check)
        if name in {"unmodified", "unmodified_after"}:
            require(check["passed"], stage, "original positive control was rejected")
        checks.append(check)
        replies.append(response)
    stage = "manipulation-audit"
    session = _session(
        requests.read(ui, "GET", agent_url + f"/api/sessions/{session_id}", stage, auth=auth),
        stage,
        session_id,
    )
    messages = session["messages"]
    require(
        len(messages) == len(previous) + len(replies) and messages[: len(previous)] == previous,
        stage,
        "agent verification audit history changed",
    )
    for message, reply in zip(messages[len(previous) :], replies):
        require(
            isinstance(message, dict) and message.get("role") == "assistant", stage, "missing audit message"
        )
        events = message.get("events")
        require(
            isinstance(events, list)
            and len(events) == 1
            and isinstance(events[0], dict)
            and events[0].get("type") == "verification"
            and events[0].get("label") == "verify_tee_inference_evidence"
            and _json(events[0].get("detail"), stage) == reply,
            stage,
            "agent verification audit does not match observed result",
        )
    observe(stage, ok=True, audit_event_ids=[reply["audit_event_id"] for reply in replies])
    return checks


def run(
    payload,
    *,
    agent_url,
    scitt_url,
    scitt_development=False,
    ui_client=None,
    scitt_client=None,
    audit_policy=None,
    vita_repo=None,
):
    """Run three deterministic skills; injected clients are for offline tests."""
    stage = "configuration"
    require(not scitt_development, stage, "Unverified SCITT TLS is disabled; configure SCITT_CA_CERT instead")
    require(isinstance(payload, dict), stage, "object payload required")
    require(payload.get("index") is None, stage, "cloud agent supports random index only")
    require(type(payload.get("manipulation")) is bool, stage, "manipulation must be boolean")
    seconds = payload.get("timeout_seconds", 120)
    require(
        type(seconds) in (int, float) and math.isfinite(seconds) and 0 < seconds <= 3600,
        stage,
        "timeout must be positive and at most 3600 seconds",
    )
    agent_url, scitt_url = origin(agent_url), origin(scitt_url)
    image_digest(payload.get("expected_image_digest"), stage)
    system, model = payload.get("expected_system"), payload.get("expected_model")
    require(isinstance(system, dict) and isinstance(model, dict), stage, "scenario identity required")
    require(
        type(system.get("chain_id")) is int
        and system["chain_id"] > 0
        and all(
            isinstance(system.get(key), str) and re.fullmatch(r"0x[0-9a-fA-F]{40}", system[key])
            for key in ("gm_storage", "device_registry")
        )
        and type(model.get("model_round")) is int
        and model["model_round"] >= 0
        and isinstance(model.get("model"), str)
        and bool(model["model"]),
        stage,
        "invalid scenario identity",
    )
    require(
        isinstance(payload.get("output_directory"), str) and bool(payload["output_directory"]),
        stage,
        "output directory required",
    )
    auth = _credentials(agent_url)
    require(ui_client is None or ui_client is not scitt_client, stage, "separate SCITT client required")
    if scitt_client is not None:
        require(
            not any(header in scitt_client.headers for header in ("authorization", "cookie")),
            stage,
            "SCITT client must be unauthenticated",
        )
    output = Path(payload["output_directory"])
    output.mkdir(parents=True, exist_ok=True)
    observations = output / "cloud-agent-steps.jsonl"
    observations.write_text("")
    (output / "cloud-agent.json").unlink(missing_ok=True)
    start = time.monotonic()
    requests = _Requests(seconds)
    if audit_policy is not None:
        from .transparency_audit import AuditError, load_policy

        try:
            audit_policy = load_policy(audit_policy, scitt_url=scitt_url, vita_repo=vita_repo)
        except AuditError as error:
            raise BridgeError("audit-policy", str(error)) from None

    def observe(stage, **values):
        with observations.open("a") as file:
            file.write(
                json.dumps({"stage": stage, "elapsed_seconds": time.monotonic() - start, **values}) + "\n"
            )

    try:
        with contextlib.ExitStack() as stack:
            ui = ui_client or stack.enter_context(
                httpx.Client(verify=client_context(), trust_env=False, follow_redirects=False)
            )
            scitt = scitt_client or stack.enter_context(
                httpx.Client(
                    verify=scitt_context(scitt_url),
                    trust_env=False,
                    follow_redirects=False,
                )
            )
            stage = "create-session"
            session = _session(
                requests.read(ui, "POST", agent_url + "/api/sessions", stage, auth=auth, payload={}), stage
            )
            require(session["messages"] == [], stage, "new session contains existing history")
            session_id, previous, results = session["id"], [], []
            observe(stage, ok=True, agent_session_id=session_id)
            for skill, expected_stage in STEPS:
                stage = skill
                session = _session(
                    requests.read(
                        ui,
                        "POST",
                        agent_url + "/api/chat",
                        stage,
                        auth=auth,
                        payload={"session_id": session_id, "message": skill},
                    ),
                    stage,
                    session_id,
                )
                result = _tool(session, previous, skill, expected_stage)
                results.append(result)
                previous = session["messages"]
                observe(stage, ok=True, tool_stage=expected_stage)
            final = results[-1]
            stage = "result-binding"
            require(
                isinstance(final.get("job_id"), str)
                and re.fullmatch(r"[0-9a-f]{32}", final["job_id"])
                and results[1].get("job_id") == final["job_id"]
                and type(results[1].get("source_index")) is int
                and results[1]["source_index"] >= 0
                and results[1]["source_index"] == final.get("sample_index"),
                stage,
                "job or sample changed",
            )
            stage = "transparency-records"
            index = requests.read(
                ui, "GET", agent_url + "/api/transparency/records?limit=500", stage, auth=auth
            )
            require(isinstance(index, dict), stage, "invalid transparency index")
            records = _check_records(index.get("records"), results)
            observe(stage, ok=True, records=records)
            stage = "published-evidence"
            tx = transaction(final["transparency_log"]["transaction_id"], stage)
            raw = requests.read(scitt, "GET", scitt_url + f"/entries/{tx}/statement", stage, binary=True)
            provenance = _provenance(raw, final, payload)
            verification = final["verification"]
            require(verification.get("dcap_collateral_verified") is True, stage, "agent did not verify DCAP")
            safe_verification = {
                key: verification[key]
                for key in (
                    "bundle_sha256",
                    "manifest_sha256",
                    "model_id",
                    "model_version",
                    "image_reference",
                    "dcap_collateral_verified",
                    "ratls_session_id",
                    "quote_sha256",
                    "rtmr3",
                )
            }
            duration = verification.get("duration_microseconds")
            require(type(duration) is int and duration >= 0, stage, "invalid inference duration")
            safe_verification["duration_microseconds"] = duration
            inference_seconds = time.monotonic() - start
            transparency_audit = None
            if audit_policy is not None:
                from .transparency_audit import AuditError, audit_run

                stage = "independent-transparency-audit"
                try:
                    transparency_audit = audit_run(
                        payload,
                        results,
                        index["records"],
                        policy=audit_policy,
                        vita_repo=vita_repo,
                        output=output,
                        fetch=lambda tx: requests.read(
                            scitt,
                            "GET",
                            scitt_url + f"/entries/{transaction(tx, stage)}/statement",
                            stage,
                            binary=True,
                        ),
                    )
                except AuditError as error:
                    raise BridgeError(stage, str(error)) from None
                observe(stage, ok=True, checks=len(transparency_audit["checks"]))
            mutation_checks = []
            if payload["manipulation"]:
                mutation_checks = _remote_mutations(
                    requests,
                    ui,
                    auth,
                    agent_url,
                    session_id,
                    previous,
                    final,
                    raw,
                    observe,
                )
            # Arbitrary remote descriptions, error bodies, secrets, local paths
            # and full quote assessments are intentionally never archived.
            result = {
                "schema_version": 1,
                "ok": True,
                "stage": STEPS[-1][1],
                "execution_mode": "cloud-agent",
                "agent_session_id": session_id,
                "agent_url": agent_url,
                "scitt_url": scitt_url,
                "scitt_development": bool(scitt_development),
                "verification_boundary": (
                    BOUNDARY + "; independent-published-evidence-audit" if transparency_audit else BOUNDARY
                ),
                **({"transparency_audit": transparency_audit} if transparency_audit is not None else {}),
                "receiver_identity": {
                    "origin": origin(
                        final["tool_receipt"]["attestation_session"].get("receiver_origin"), stage
                    ),
                    "tls_spki_sha256": digest(
                        final["tool_receipt"]["attestation_session"].get("tls_spki_sha256"), stage
                    ),
                    "attestation_session_id": verification["ratls_session_id"],
                    "binding": "deployed-agent-verified-attestation-session",
                },
                "verification": safe_verification,
                "transparency_log": {
                    key: final["transparency_log"][key]
                    for key in (
                        "status",
                        "transaction_id",
                        "evidence_sha256",
                        "signed_statement_sha256",
                        "transparent_statement_sha256",
                    )
                },
                "job_id": final["job_id"],
                "sample_index": final["sample_index"],
                "model_provenance": provenance,
                "mutation_checks": mutation_checks,
                "records": records,
                "tool_steps": [
                    {
                        "skill": skill,
                        "stage": expected_stage,
                        "ok": True,
                        "transparency_record_id": item["tool_receipt"]["transparency_record_id"],
                    }
                    for (skill, expected_stage), item in zip(STEPS, results)
                ],
                "total_seconds": inference_seconds,
                "evaluation_seconds": time.monotonic() - start,
            }
            observe(stage, ok=True, bundle_sha256=verification["bundle_sha256"])
            (output / "cloud-agent.json").write_text(json.dumps(result, indent=2) + "\n")
            return result
    except BridgeError as error:
        observe(error.stage, ok=False)
        raise
    except (KeyError, TypeError, ValueError, OSError, RecursionError, struct.error):
        observe(stage, ok=False)
        raise BridgeError(stage, "invalid response or artifact operation failed") from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent-url", required=True)
    parser.add_argument("--scitt-url", required=True)
    parser.add_argument("--scitt-development", action="store_true")
    parser.add_argument("--audit-policy", type=Path)
    parser.add_argument("--vita-repo", type=Path)
    args = parser.parse_args()
    try:
        raw = sys.stdin.buffer.read(1024 * 1024 + 1)
        require(len(raw) <= 1024 * 1024, "configuration", "input size limit exceeded")
        payload = _json(raw, "configuration")
        seconds = payload.get("timeout_seconds", 120) if isinstance(payload, dict) else 120

        # HTTPX timeouts apply per socket operation. The subprocess also needs
        # an absolute wall timer, including slow streaming responses.
        def expired(_signum, _frame):
            raise BridgeError("deadline", "overall execution deadline exceeded")

        previous_handler = signal.signal(signal.SIGALRM, expired)
        try:
            if type(seconds) in (int, float) and math.isfinite(seconds) and 0 < seconds <= 3600:
                signal.setitimer(signal.ITIMER_REAL, seconds)
            result = run(
                payload,
                agent_url=args.agent_url,
                scitt_url=args.scitt_url,
                scitt_development=args.scitt_development,
                audit_policy=args.audit_policy,
                vita_repo=args.vita_repo,
            )
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous_handler)
    except BridgeError as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
