"""Bounded external security probes against deployed VITA-FL services.

Only the identical current training configuration is submitted to Control.
Contract attacks use eth_call: no transaction is signed, broadcast or mined.
The normal deployed-agent workflow supplies the positive inference control.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import json
import math
import os
import re
import signal
import ssl
import sys
import time
from pathlib import Path

import httpx
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from eth_abi import decode, encode
from eth_abi.exceptions import DecodingError
from eth_utils import keccak

from . import cloud_agent_bridge as cloud

CONTROL_DENIAL = "invalid control administrator token"
INFERENCE_DENIAL = "Invalid attested agent authorization"
UI_CHALLENGE = 'Basic realm="Master Thesis DFL"'
CONFIG_FIELDS = ("worker_count", "client_limit", "rounds", "epoch", "model_submission_deadline_ms")
REQUIRED_CHECKS = (
    "ui_missing_credentials",
    "ui_wrong_credentials",
    "control_missing_credentials",
    "control_wrong_credentials",
    "control_configuration_unchanged",
    "coordination_stale_round",
    "coordination_wrong_aggregator",
    "coordination_unregistered_action_key",
    "coordination_policy_owner",
    "agent_positive_control",
    "inference_fetch_missing_authorization",
    "inference_fetch_spoofed_authorization",
    "inference_job_missing_authorization",
    "inference_job_spoofed_authorization",
    "inference_run_missing_authorization",
    "inference_run_spoofed_authorization",
)
COVERAGE_GAPS = (
    ("T1", "not-tested", "Genuine hardware evidence for a substituted workload is not injected."),
    (
        "T2",
        "not-tested",
        "No replay of a captured valid PoP request or admission quote; only round/aggregator guards.",
    ),
    ("T3", "not-tested", "Existing external APIs do not inject signed training-shard mutations."),
    ("T4", "not-tested", "Positive publication binding is audited; no storage substitution is induced."),
    ("T5", "not-tested", "HTTP authorization does not establish every encryption or key-custody property."),
    (
        "T6",
        "separate-system-scenario",
        "Real outage/quorum/recovery requires the separate recovery scenario.",
    ),
    (
        "T7",
        "residual",
        "Valid poisoned contributions and clinical correctness are outside the active mean's guarantee.",
    ),
    (
        "T8",
        "not-tested",
        "No altered evidence is sent to the deployed verifier; cloud manipulation is disabled.",
    ),
    (
        "T9",
        "not-tested",
        "Tool stage order, general prompt injection and malicious tool metadata are not tested.",
    ),
    (
        "T10",
        "not-tested",
        "Publication completeness is audited on success; no suppression or log outage is induced.",
    ),
    (
        "T11",
        "residual",
        "Exact ledger bytes are read back; no independent witness establishes split-view consistency.",
    ),
    (
        "T12",
        "not-tested",
        "Bounded probes are not load tests or infrastructure-wide denial-of-service recovery.",
    ),
    (
        "T13",
        "residual",
        "Cryptographic, governance, key and platform-root compromise remain assumption boundaries.",
    ),
    ("T14", "residual", "A sufficient colluding coalition is not prevented by these authorization guards."),
)


def need(value, stage, message):
    cloud.require(value, "security-" + stage, message)


def address(value, stage="configuration"):
    need(isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]{40}", value), stage, "invalid address")
    need(int(value[2:], 16) != 0, stage, "zero address")
    return value.lower()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class ReceiverTransportError(httpx.TransportError):
    """Only carries the failed transport phase and exception type."""


class Requests:
    """Shared absolute budget; CLI/Runner additionally enforce a process deadline."""

    def __init__(self, seconds):
        self.deadline = time.monotonic() + seconds
        self.sequence = 0

    def remaining(self):
        seconds = self.deadline - time.monotonic()
        need(seconds > 0, "deadline", "overall execution deadline exceeded")
        return seconds

    def request(self, client, method, url, stage, *, headers=None, payload=None, auth=None):
        client.cookies.clear()
        try:
            with client.stream(
                method,
                url,
                json=payload,
                headers=headers,
                auth=auth,
                follow_redirects=False,
                timeout=min(30, self.remaining()),
            ) as response:
                raw = bytearray()
                for chunk in response.iter_bytes():
                    self.remaining()
                    raw.extend(chunk)
                    need(len(raw) <= cloud.MAX_JSON, stage, "response size limit exceeded")
                self.remaining()
                # The raw response is used in memory only. Artifacts contain
                # known reasons, status codes and hashes, never arbitrary bodies.
                return response.status_code, response.headers, bytes(raw)
        except ReceiverTransportError as error:
            raise cloud.BridgeError("security-" + stage, str(error)) from None
        except (httpx.HTTPError, OSError):
            raise cloud.BridgeError("security-" + stage, "HTTP transport failed") from None
        finally:
            client.cookies.clear()

    def json(self, client, method, url, stage, **kwargs):
        status, _, raw = self.request(client, method, url, stage, **kwargs)
        need(status == 200, stage, f"HTTP {status}; positive control unavailable")
        return cloud._json(raw, "security-" + stage)

    def rpc(self, client, url, method, params):
        # Deliberately no generic write-RPC escape hatch.
        need(
            method in {"eth_chainId", "eth_blockNumber", "eth_getCode", "eth_call"},
            "rpc",
            "read-only RPC required",
        )
        self.sequence += 1
        value = self.json(
            client,
            "POST",
            url,
            "rpc",
            payload={
                "jsonrpc": "2.0",
                "id": self.sequence,
                "method": method,
                "params": params,
            },
        )
        need(
            isinstance(value, dict)
            and value.get("jsonrpc") == "2.0"
            and type(value.get("id")) is int
            and value["id"] == self.sequence
            and (("result" in value) != ("error" in value)),
            "rpc",
            "invalid JSON-RPC envelope",
        )
        return value

    def result(self, client, url, method, params):
        value = self.rpc(client, url, method, params)
        need("result" in value, "rpc", "read-only chain query failed")
        return value["result"]

    def call(self, client, url, contract, signature, outputs, *, args=(), types=(), block):
        data = "0x" + (keccak(text=signature)[:4] + encode(types, args)).hex()
        raw = self.result(client, url, "eth_call", [{"to": contract, "data": data}, block])
        need(
            isinstance(raw, str) and re.fullmatch(r"0x(?:[0-9a-fA-F]{2})*", raw), "rpc", "invalid ABI result"
        )
        try:
            return decode(outputs, bytes.fromhex(raw[2:]))
        except (DecodingError, ValueError):
            raise cloud.BridgeError("security-rpc", "invalid ABI result") from None


class PinnedReceiverTransport(httpx.BaseTransport):
    """Authenticate TLS to the agent-verified key before sending any HTTP bytes.

    RA-TLS uses a self-signed certificate. Its authority is the exact public key
    bound to the successful deployed-agent attestation, not public CA issuance.
    This transport carries only absent or deliberately invalid credentials.
    """

    def __init__(self, origin, spki_sha256, budget, *, connection_factory=None):
        self.origin = cloud.origin(origin, "security-receiver-pin")
        self.pin = cloud.digest(spki_sha256, "security-receiver-pin")
        self.budget = budget
        self.factory = connection_factory or http.client.HTTPSConnection

    def _connect(self, host, port, context):
        for attempt in range(3):
            connection = self.factory(host, port, timeout=min(30, self.budget.remaining()), context=context)
            try:
                connection.connect()
            except (ssl.SSLEOFError, ConnectionResetError):
                connection.close()
                if attempt == 2:
                    raise
                time.sleep(min(0.25, self.budget.remaining()))
            except BaseException:
                connection.close()
                raise
            else:
                return connection

    def handle_request(self, request):
        parsed = request.url
        need(
            str(parsed.copy_with(path="/", query=None)).rstrip("/") == self.origin,
            "receiver-pin",
            "receiver origin changed",
        )
        need(
            request.headers.get("authorization") in (None, "Bearer security-probe-invalid")
            and "cookie" not in request.headers,
            "receiver-pin",
            "real credentials forbidden on probe transport",
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        connection = None
        phase = "TLS handshake"
        try:
            # Retry only a dropped handshake, before sending any HTTP bytes.
            connection = self._connect(parsed.host, parsed.port or 443, context)
            certificate = connection.sock.getpeercert(binary_form=True)
            need(
                isinstance(certificate, bytes) and bool(certificate),
                "receiver-pin",
                "TLS peer certificate unavailable",
            )
            try:
                peer_key = (
                    x509.load_der_x509_certificate(certificate)
                    .public_key()
                    .public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
                )
            except (ValueError, TypeError):
                raise cloud.BridgeError("security-receiver-pin", "TLS peer certificate invalid") from None
            need(sha(peer_key) == self.pin, "receiver-pin", "TLS peer differs from agent-verified key")
            self.budget.remaining()
            phase = "HTTP request"
            connection.request(
                request.method,
                parsed.raw_path.decode("ascii"),
                body=request.content,
                headers=dict(request.headers),
            )
            connection.sock.settimeout(min(30, self.budget.remaining()))
            phase = "HTTP response"
            response = connection.getresponse()
            raw = bytearray()
            while True:
                self.budget.remaining()
                chunk = response.read1(65536)
                if not chunk:
                    break
                raw.extend(chunk)
                need(len(raw) <= cloud.MAX_JSON, "inference-auth", "response size limit exceeded")
            self.budget.remaining()
            return httpx.Response(
                response.status, headers=response.getheaders(), content=bytes(raw), request=request
            )
        except (OSError, http.client.HTTPException) as error:
            raise ReceiverTransportError(f"{phase} failed ({type(error).__name__})") from None
        finally:
            if connection is not None:
                connection.close()


def _config(value):
    need(
        isinstance(value, dict)
        and all(type(value.get(key)) is int and value[key] > 0 for key in CONFIG_FIELDS),
        "control",
        "invalid current training configuration",
    )
    return {key: value[key] for key in CONFIG_FIELDS}


def _denial(
    requests,
    client,
    method,
    url,
    name,
    record,
    *,
    expected,
    field,
    threats,
    boundary,
    headers=None,
    payload=None,
    auth=None,
):
    started = time.monotonic()
    status, response_headers, raw = requests.request(
        client, method, url, name, headers=headers, payload=payload, auth=auth
    )
    actual = {"http_status": status, "response_sha256": sha(raw)}
    if field == "www-authenticate":
        reason_matches = response_headers.get(field) == expected
        actual["challenge_matches"] = reason_matches
    else:
        try:
            body = cloud._json(raw, "security-" + name)
        except cloud.BridgeError:
            body = None
        reason_matches = isinstance(body, dict) and body.get(field) == expected
        actual["reason_matches"] = reason_matches
    # Authentication failures must have the deployed implementation's exact
    # reason. A generic 401, TLS/proxy error or a 5xx cannot count as rejection.
    expected_value = {"http_status": 401, field: expected}
    record(
        name,
        threats,
        boundary,
        expected_value,
        actual,
        status == 401 and reason_matches,
        started,
        error=status >= 500 or 300 <= status < 400,
    )


def _auth_probes(requests, client, payload, agent_url, record):
    for suffix, auth in (
        ("missing_credentials", None),
        ("wrong_credentials", httpx.BasicAuth("security-probe-invalid", "invalid")),
    ):
        _denial(
            requests,
            client,
            "GET",
            agent_url + "/api/sessions",
            "ui_" + suffix,
            record,
            expected=UI_CHALLENGE,
            field="www-authenticate",
            threats=["T9"],
            boundary="deployed-ui-authentication",
            auth=auth,
        )
    token_name = payload["admin_token_env"]
    token = os.environ.get(token_name, "")
    need(
        bool(token) and "\n" not in token and "\r" not in token,
        "configuration",
        "admin token environment is missing",
    )
    control = payload["control_url"]
    authorized = {"Authorization": "Bearer " + token}
    # This protected read proves that the supplied admin credential reaches
    # the intended Control service before attempting any negative write.
    workers = requests.json(
        client, "GET", control + "/api/phala/workers", "control-positive", headers=authorized
    )
    need(
        isinstance(workers, dict)
        and workers.get("mode") == "phala"
        and isinstance(workers.get("workers"), list)
        and bool(workers["workers"]),
        "control-positive",
        "expected deployed Phala worker inventory",
    )
    original = _config(
        requests.json(client, "GET", control + "/api/training/config", "control-read", headers=authorized)
    )
    invalid = "security-probe-invalid" + ("-different" if token == "security-probe-invalid" else "")
    for suffix, headers in (
        ("missing_credentials", {}),
        ("wrong_credentials", {"Authorization": "Bearer " + invalid}),
    ):
        _denial(
            requests,
            client,
            "POST",
            control + "/api/training/config",
            "control_" + suffix,
            record,
            expected=CONTROL_DENIAL,
            field="detail",
            threats=["T1", "T9"],
            boundary="deployed-control-authorization",
            headers=headers,
            payload=original,
        )
    started = time.monotonic()
    after = _config(
        requests.json(client, "GET", control + "/api/training/config", "control-readback", headers=authorized)
    )
    record(
        "control_configuration_unchanged",
        ["T1", "T9"],
        "deployed-control-authorization",
        original,
        after,
        original == after,
        started,
    )


def _revert(value):
    error = value.get("error")
    need(
        isinstance(error, dict) and type(error.get("code")) is int and error["code"] in (3, -32000),
        "coordination",
        "expected EVM revert, not infrastructure/JSON-RPC failure",
    )
    raw = error.get("data")
    need(
        isinstance(raw, str) and re.fullmatch(r"0x08c379a0(?:[0-9a-fA-F]{2})+", raw),
        "coordination",
        "missing ABI Error(string) revert data",
    )
    try:
        encoded = bytes.fromhex(raw[10:])
        reason = decode(["string"], encoded)[0]
        need(encode(["string"], [reason]) == encoded, "coordination", "noncanonical revert data")
        return reason
    except (DecodingError, ValueError):
        raise cloud.BridgeError("security-coordination", "invalid revert data") from None


def _coordination_probes(requests, client, payload, record):
    system, url = payload["expected_system"], payload["rpc_url"]
    chain_id = requests.result(client, url, "eth_chainId", [])
    need(chain_id == hex(system["chain_id"]), "coordination", "chain id mismatch")
    block = requests.result(client, url, "eth_blockNumber", [])
    need(isinstance(block, str) and re.fullmatch(r"0x[0-9a-fA-F]+", block), "coordination", "invalid block")
    gm, registry = system["gm_storage"], system["device_registry"]

    def call(contract, signature, outputs, args=(), types=()):
        return requests.call(client, url, contract, signature, outputs, args=args, types=types, block=block)

    selection = address(call(gm, "aggregator_selection_address()", ["address"])[0], "coordination")
    need(
        selection == system["aggregator_selection"].lower()
        and call(gm, "device_registry_address()", ["address"])[0].lower() == registry.lower(),
        "coordination",
        "contract identity mismatch",
    )
    for contract in (gm, registry, selection):
        code = requests.result(client, url, "eth_getCode", [contract, block])
        need(
            isinstance(code, str) and re.fullmatch(r"0x(?:[0-9a-fA-F]{2})+", code) and int(code[2:], 16) != 0,
            "coordination",
            "contract has no code",
        )
    round_number = call(gm, "getRound()", ["uint256"])[0]
    aggregator = address(call(selection, "getCurrentAggregator()", ["address"])[0], "coordination")
    need(round_number > 0, "coordination", "completed bootstrap required")
    need(call(registry, "runRosterFrozen()", ["bool"])[0] is True, "coordination", "roster is not frozen")
    roster = call(registry, "getRunRoster()", ["address[]"])[0]
    need(
        bool(roster) and len(roster) == len(set(roster)) and aggregator in roster,
        "coordination",
        "invalid frozen roster",
    )
    # Derive W0's public origin and key from the admitted registry binding,
    # never from a caller-supplied arbitrary receiver URL.
    admitted, receiver_url, receiver_key = call(
        registry, "getSelloReceiver(address)", ["bool", "string", "bytes32"], [roster[0]], ["address"]
    )
    need(admitted is True and receiver_key != bytes(32), "coordination", "receiver is not admitted")
    receiver_url = cloud.origin(receiver_url, "security-coordination")
    outsider = "0x" + "00" * 19 + "01"
    need(
        outsider not in roster
        and outsider != aggregator
        and outsider != call(registry, "owner()", ["address"])[0].lower()
        and call(registry, "participantForActionKey(address)", ["address"], [outsider], ["address"])[0]
        == "0x" + "00" * 20,
        "coordination",
        "probe caller unexpectedly has authority",
    )
    probes = (
        (
            "coordination_stale_round",
            ["T2", "T6"],
            selection,
            "reportAggregatorTimeout(uint256,address)",
            [round_number - 1, aggregator],
            ["uint256", "address"],
            "timeout round mismatch",
        ),
        (
            "coordination_wrong_aggregator",
            ["T2", "T6"],
            selection,
            "reportAggregatorTimeout(uint256,address)",
            [round_number, outsider],
            ["uint256", "address"],
            "timeout aggregator mismatch",
        ),
        (
            "coordination_unregistered_action_key",
            ["T1", "T6"],
            selection,
            "setSystemState(string)",
            ["TRAINING"],
            ["string"],
            "action key not registered",
        ),
        (
            "coordination_policy_owner",
            ["T1"],
            registry,
            "setExpectedWorkerImageDigest(bytes32)",
            [bytes.fromhex("11" * 32)],
            ["bytes32"],
            "not owner",
        ),
    )
    for name, threats, contract, signature, args, types, expected in probes:
        started = time.monotonic()
        data = "0x" + (keccak(text=signature)[:4] + encode(types, args)).hex()
        value = requests.rpc(
            client, url, "eth_call", [{"from": outsider, "to": contract, "data": data}, block]
        )
        reason = _revert(value) if "error" in value else None
        actual = {
            "block": block,
            "from": outsider,
            "to": contract,
            "selector": data[:10],
            "reverted": "error" in value,
            "reason_matches": reason == expected,
        }
        record(
            name,
            threats,
            "deployed-contract-eth_call-simulation",
            {"revert_reason": expected},
            actual,
            reason == expected,
            started,
        )
    return {"block": block, "receiver_url": receiver_url, "receiver_account": roster[0]}


def _inference_probes(requests, client, receiver_url, inference, record):
    job = inference["job_id"]
    session_id = inference["verification"]["ratls_session_id"]
    # Genuine public session identifiers do not supply a token or its PoP key.
    # Spoofing headers intentionally supplies no valid token or signature.
    spoof = {
        "Authorization": "Bearer security-probe-invalid",
        "X-Vita-Attestation-Session": session_id,
        "X-Vita-Tls-Spki": "00" * 32,
        "X-Vita-PoP": "invalid",
    }
    for name, method, path, payload in (
        ("fetch", "POST", "/v1/models/fetch", {}),
        ("job", "GET", f"/v1/jobs/{job}", None),
        ("run", "POST", f"/v1/jobs/{job}/run", None),
    ):
        for suffix, headers in (("missing_authorization", {}), ("spoofed_authorization", spoof)):
            _denial(
                requests,
                client,
                method,
                receiver_url + path,
                f"inference_{name}_{suffix}",
                record,
                expected=INFERENCE_DENIAL,
                field="error",
                threats=["T5", "T9"],
                boundary="deployed-inference-authorization-on-agent-attested-TLS-key",
                headers=headers,
                payload=payload,
            )


def run(
    payload,
    *,
    agent_url,
    scitt_url,
    scitt_development=False,
    probe_client=None,
    ui_client=None,
    scitt_client=None,
    receiver_connection_factory=None,
    audit_policy=None,
    vita_repo=None,
):
    """Execute all three probes; clients can be injected for offline tests only."""
    need(isinstance(payload, dict), "configuration", "object payload required")
    seconds = payload.get("timeout_seconds", 600)
    need(
        type(seconds) in (int, float) and math.isfinite(seconds) and 0 < seconds <= 3600,
        "configuration",
        "timeout must be positive and at most 3600 seconds",
    )
    need(
        payload.get("manipulation", False) is False and payload.get("index") is None,
        "configuration",
        "security probes do not support manipulation or fixed image indexes",
    )
    agent_url, scitt_url = cloud.origin(agent_url), cloud.origin(scitt_url)
    payload = dict(payload)
    for key in ("control_url", "rpc_url"):
        payload[key] = cloud.origin(payload.get(key), "security-configuration")
    need(
        payload["control_url"] != agent_url,
        "configuration",
        "Control must use its direct origin, not the UI proxy",
    )
    system = payload.get("expected_system")
    need(
        isinstance(system, dict) and type(system.get("chain_id")) is int and system["chain_id"] > 0,
        "configuration",
        "expected chain identity required",
    )
    for key in ("gm_storage", "device_registry", "aggregator_selection"):
        address(system.get(key))
    model = payload.get("expected_model")
    need(
        isinstance(model, dict)
        and type(model.get("model_round")) is int
        and model["model_round"] >= 0
        and isinstance(model.get("model"), str)
        and bool(model["model"]),
        "configuration",
        "expected finalized model required",
    )
    cloud.image_digest(payload.get("expected_image_digest"), "security-configuration")
    need(
        isinstance(payload.get("admin_token_env"), str)
        and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", payload["admin_token_env"]),
        "configuration",
        "admin token environment name required",
    )
    need(
        isinstance(payload.get("output_directory"), str) and bool(payload["output_directory"]),
        "configuration",
        "output directory required",
    )
    # Validate credentials before even the identical-config negative writes.
    cloud._credentials(agent_url)
    output = Path(payload["output_directory"])
    output.mkdir(parents=True, exist_ok=True)
    trace = output / "security-steps.jsonl"
    trace.write_text("")
    (output / "security.json").unlink(missing_ok=True)
    started, checks = time.monotonic(), []
    requests = Requests(seconds)
    result = {
        "schema_version": 1,
        "ok": False,
        "status": "ERROR",
        "stage": "security-probes-completed",
        "execution_mode": "cloud-agent-security",
        "checks": checks,
        "coverage_gaps": [
            {"threat": threat, "status": "SKIP", "boundary": boundary, "reason": reason}
            for threat, boundary, reason in COVERAGE_GAPS
        ],
    }

    def record(name, threats, boundary, expected, actual, passed, start, *, error=False):
        check = {
            "name": name,
            "threats": threats,
            "boundary": boundary,
            "expected": expected,
            "actual": actual,
            "passed": bool(passed),
            "status": "ERROR" if error else "PASS" if passed else "FAIL",
            "duration_seconds": time.monotonic() - start,
        }
        checks.append(check)
        with trace.open("a") as file:
            file.write(json.dumps(check) + "\n")
        need(not error, name, "infrastructure/redirect response cannot prove rejection")

    try:
        with contextlib.ExitStack() as stack:
            client = probe_client or stack.enter_context(
                httpx.Client(verify=cloud.client_context(), trust_env=False, follow_redirects=False)
            )
            need(
                not client.headers.get("Authorization")
                and not client.headers.get("Cookie")
                and client.auth is None,
                "configuration",
                "probe client must have no default credentials",
            )
            _auth_probes(requests, client, payload, agent_url, record)
            chain = _coordination_probes(requests, client, payload, record)
            result["chain_probe"] = chain
            positive_started = time.monotonic()
            inference = cloud.run(
                {**payload, "index": None, "manipulation": False, "timeout_seconds": requests.remaining()},
                agent_url=agent_url,
                scitt_url=scitt_url,
                scitt_development=scitt_development,
                ui_client=ui_client,
                scitt_client=scitt_client,
                audit_policy=audit_policy,
                vita_repo=vita_repo,
            )
            result["inference"] = inference
            result["agent_session_id"] = inference["agent_session_id"]
            record(
                "agent_positive_control",
                ["T4", "T8", "T10", "T11"],
                "deployed-agent-success-and-independent-ledger-hash-readback",
                "three verified tools, Sello/session records and exact SCITT evidence bound to the finalized model",
                {
                    "agent_session_id": inference["agent_session_id"],
                    "job_id": inference["job_id"],
                    "bundle_sha256": inference["verification"]["bundle_sha256"],
                },
                True,
                positive_started,
            )
            receiver = inference.get("receiver_identity")
            need(
                isinstance(receiver, dict)
                and receiver.get("origin") == chain["receiver_url"]
                and receiver.get("attestation_session_id") == inference["verification"]["ratls_session_id"]
                and receiver.get("binding") == "deployed-agent-verified-attestation-session",
                "receiver-pin",
                "missing or mismatched agent-verified receiver binding",
            )
            result["receiver_identity"] = receiver
            transport = PinnedReceiverTransport(
                receiver["origin"],
                receiver.get("tls_spki_sha256"),
                requests,
                connection_factory=receiver_connection_factory,
            )
            with httpx.Client(
                transport=transport, trust_env=False, follow_redirects=False
            ) as receiver_client:
                _inference_probes(requests, receiver_client, chain["receiver_url"], inference, record)
            need(
                tuple(check["name"] for check in checks) == REQUIRED_CHECKS, "result", "incomplete probe set"
            )
            result["ok"] = all(check["passed"] for check in checks)
            result["status"] = "PASS" if result["ok"] else "FAIL"
    except cloud.BridgeError as error:
        result["error"] = {"stage": error.stage, "message": str(error)}
    except (KeyError, TypeError, ValueError, OSError, DecodingError, RecursionError):
        result["error"] = {
            "stage": "security-response",
            "message": "invalid response or artifact operation failed",
        }
    result["total_seconds"] = time.monotonic() - started
    (output / "security.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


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
        need(len(raw) <= 1024 * 1024, "configuration", "input size limit exceeded")
        payload = cloud._json(raw, "security-configuration")
        seconds = payload.get("timeout_seconds", 600) if isinstance(payload, dict) else 600

        def expired(_signum, _frame):
            raise cloud.BridgeError("security-deadline", "overall execution deadline exceeded")

        previous = signal.signal(signal.SIGALRM, expired)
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
            signal.signal(signal.SIGALRM, previous)
    except cloud.BridgeError as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
