"""Offline HTTP/RPC contracts: these fixtures are not evidence of a Phala run."""

import datetime
import io
import json
import signal
import socket
import ssl
import time
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID
from eth_abi import decode, encode
from eth_utils import keccak
from test_cloud_agent_bridge import GM, IMAGE, JOB, REGISTRY, SCITT, SESSION, UI, ScriptedCloud

from vita_fl_td import cloud_agent_bridge as cloud
from vita_fl_td import security_bridge as bridge

CONTROL = "https://control.example.test"
RPC = "https://rpc.example.test"
RECEIVER = "https://worker.example.test"
SELECTION = "0x" + "12" * 20
W0 = "0x" + "34" * 20
AGGREGATOR = "0x" + "56" * 20
OWNER = "0x" + "78" * 20


def selector(signature):
    return "0x" + keccak(text=signature)[:4].hex()


def certificate():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "offline receiver fixture")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(Encoding.DER), bridge.sha(
        key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    )


class Connection:
    def __init__(self, services, host, port, *, timeout, context):
        assert host == "worker.example.test" and port == 443
        assert timeout > 0
        self.services, self.sock = services, self
        self.response = None

    def connect(self):
        self.services.connect_count += 1

    def getpeercert(self, *, binary_form):
        assert binary_form is True
        return (
            self.services.peer_override
            if self.services.peer_override is not None
            else self.services.peer_certificate
        )

    def request(self, method, path, *, body, headers):
        self.services.sent_http_count += 1
        request = httpx.Request(method, RECEIVER + path, content=body, headers=headers)
        response = self.services.respond(request)
        self.response = response
        self.body = io.BytesIO(response.content)
        self.status = response.status_code

    def settimeout(self, seconds):
        assert seconds > 0

    def getresponse(self):
        assert self.response is not None
        return self

    def getheaders(self):
        return list(self.response.headers.items())

    def read1(self, size):
        return self.body.read(size)

    def close(self):
        self.services.closed_count += 1


class Services:
    def __init__(self):
        self.cloud = ScriptedCloud()
        self.calls = []
        self.config = {
            "worker_count": 6,
            "client_limit": 5,
            "rounds": 5,
            "epoch": 1,
            "model_submission_deadline_ms": 45000,
        }
        self.mutate = lambda request, response: response
        self.chain_id = "0x7a69"
        self.revert_codes = {}
        self.peer_certificate, self.peer_pin = certificate()
        self.connect_count = 0
        self.sent_http_count = 0
        self.closed_count = 0
        self.peer_override = None
        for result in self.cloud.results:
            result["tool_receipt"]["attestation_session"]["tls_spki_sha256"] = self.peer_pin
        for record in self.cloud.records:
            verification = record.get("verification", {})
            if "tls_spki_sha256" in verification:
                verification["tls_spki_sha256"] = self.peer_pin

    def respond(self, request):
        self.calls.append(request)
        return self.mutate(request, self.handle(request))

    def handle(self, request):
        host, path = request.url.host, request.url.path
        if host == "ui.example.test":
            if request.headers.get("Authorization") != "Basic dXNlcjpwYXNzd29yZA==":
                return httpx.Response(
                    401,
                    content=b"private nginx body omitted",
                    headers={"WWW-Authenticate": bridge.UI_CHALLENGE},
                )
            return self.cloud.handle(request)
        if host == "ledger.example.test":
            return self.cloud.handle(request)
        if host == "control.example.test":
            if path == "/api/phala/workers":
                assert request.headers.get("Authorization") == "Bearer private-control-token"
                return httpx.Response(200, json={"mode": "phala", "workers": [{"worker": "worker0"}]})
            assert path == "/api/training/config"
            if request.method == "GET":
                assert request.headers.get("Authorization") == "Bearer private-control-token"
                return httpx.Response(200, json={**self.config, "requested_training_rounds": 5})
            assert request.method == "POST"
            assert json.loads(request.content) == self.config
            assert request.headers.get("Authorization") != "Bearer private-control-token"
            return httpx.Response(401, json={"detail": bridge.CONTROL_DENIAL})
        if host == "worker.example.test":
            assert path in ("/v1/models/fetch", f"/v1/jobs/{JOB}", f"/v1/jobs/{JOB}/run")
            assert request.headers.get("Authorization") in (None, "Bearer security-probe-invalid")
            assert "cookie" not in request.headers
            return httpx.Response(401, json={"error": bridge.INFERENCE_DENIAL})
        assert host == "rpc.example.test"
        request_value = json.loads(request.content)
        method, params = request_value["method"], request_value["params"]
        assert method in {"eth_chainId", "eth_blockNumber", "eth_getCode", "eth_call"}
        response = {"jsonrpc": "2.0", "id": request_value["id"]}
        if method == "eth_chainId":
            response["result"] = self.chain_id
        elif method == "eth_blockNumber":
            response["result"] = "0x33"
        elif method == "eth_getCode":
            assert params[1] == "0x33"
            response["result"] = "0x6000"
        else:
            call, block = params
            assert block == "0x33"
            key = call["data"][:10]
            reads = {
                selector("aggregator_selection_address()"): (["address"], [SELECTION]),
                selector("device_registry_address()"): (["address"], [REGISTRY]),
                selector("getRound()"): (["uint256"], [6]),
                selector("getCurrentAggregator()"): (["address"], [AGGREGATOR]),
                selector("runRosterFrozen()"): (["bool"], [True]),
                selector("getRunRoster()"): (["address[]"], [[W0, AGGREGATOR]]),
                selector("getSelloReceiver(address)"): (
                    ["bool", "string", "bytes32"],
                    [True, RECEIVER, b"r" * 32],
                ),
                selector("owner()"): (["address"], [OWNER]),
                selector("participantForActionKey(address)"): (["address"], ["0x" + "00" * 20]),
            }
            if key in reads:
                assert "from" not in call
                types, values = reads[key]
                response["result"] = "0x" + encode(types, values).hex()
            else:
                assert call["from"] == "0x" + "00" * 19 + "01"
                if key == selector("reportAggregatorTimeout(uint256,address)"):
                    number, _ = decode(["uint256", "address"], bytes.fromhex(call["data"][10:]))
                    reason = "timeout round mismatch" if number == 5 else "timeout aggregator mismatch"
                elif key == selector("setSystemState(string)"):
                    reason = "action key not registered"
                else:
                    assert key == selector("setExpectedWorkerImageDigest(bytes32)")
                    reason = "not owner"
                reason = self.revert_codes.get(reason, reason)
                response["error"] = {
                    "code": 3,
                    "message": "execution reverted: " + reason,
                    "data": "0x08c379a0" + encode(["string"], [reason]).hex(),
                }
        return httpx.Response(200, json=response)


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("security test attempted a real network connection")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)


@pytest.fixture
def payload(tmp_path, monkeypatch):
    netrc = tmp_path / "netrc"
    netrc.write_text("machine ui.example.test login user password password\n")
    netrc.chmod(0o600)
    monkeypatch.setenv("NETRC", str(netrc))
    monkeypatch.setenv("SECURITY_CONTROL_TOKEN", "private-control-token")
    return {
        "output_directory": str(tmp_path / "results"),
        "timeout_seconds": 120,
        "control_url": CONTROL,
        "rpc_url": RPC,
        "admin_token_env": "SECURITY_CONTROL_TOKEN",
        "expected_image_digest": IMAGE,
        "expected_system": {
            "chain_id": 31337,
            "gm_storage": GM,
            "device_registry": REGISTRY,
            "aggregator_selection": SELECTION,
        },
        "expected_model": {"model_round": 4, "model": "bafy-model-actual"},
    }


def execute(payload, services, **kwargs):
    with (
        httpx.Client(transport=httpx.MockTransport(services.respond)) as probe,
        httpx.Client(transport=httpx.MockTransport(services.respond)) as ui,
        httpx.Client(transport=httpx.MockTransport(services.respond)) as scitt,
    ):
        return bridge.run(
            payload,
            agent_url=UI,
            scitt_url=SCITT,
            probe_client=probe,
            ui_client=ui,
            scitt_client=scitt,
            receiver_connection_factory=lambda *args, **options: Connection(services, *args, **options),
            **kwargs,
        )


def test_all_probes_use_actual_http_contracts_and_positive_control(payload):
    services = Services()
    result = execute(payload, services)
    assert result["ok"] is True and result["status"] == "PASS"
    assert tuple(check["name"] for check in result["checks"]) == bridge.REQUIRED_CHECKS
    assert all(check["passed"] is True for check in result["checks"])
    assert result["inference"]["ok"] is True
    assert services.connect_count == services.sent_http_count == services.closed_count == 6
    assert result["receiver_identity"]["tls_spki_sha256"] == services.peer_pin
    assert result["agent_session_id"] == result["inference"]["agent_session_id"] == SESSION
    chats = [json.loads(request.content) for request in services.calls if request.url.path == "/api/chat"]
    assert [chat["message"] for chat in chats] == [step[0] for step in cloud.STEPS]
    assert (
        len(
            [
                request
                for request in services.calls
                if request.url.path == "/api/sessions" and request.method == "POST"
            ]
        )
        == 1
    )
    output = Path(payload["output_directory"])
    assert json.loads((output / "security.json").read_text()) == result
    assert json.loads((output / "cloud-agent.json").read_text()) == result["inference"]
    assert len((output / "security-steps.jsonl").read_text().splitlines()) == len(bridge.REQUIRED_CHECKS)
    for path in output.iterdir():
        assert "private-control-token" not in path.read_text()
        assert "unused remote prose" not in path.read_text()
    assert all(gap["status"] == "SKIP" and "passed" not in gap for gap in result["coverage_gaps"])
    assert {gap["threat"] for gap in result["coverage_gaps"]} == {f"T{i}" for i in range(1, 15)}
    for request in services.calls:
        assert "reset" not in request.url.path and "start" not in request.url.path
        if request.url.host != "control.example.test":
            assert "private-control-token" not in request.headers.get("authorization", "")
        if request.url.host != "ui.example.test":
            assert not request.headers.get("authorization", "").startswith("Basic ")


@pytest.mark.parametrize("status", [200, 403, 404, 500, 503, 302])
def test_non_401_is_never_an_authorization_pass(payload, status):
    services = Services()
    services.mutate = lambda request, response: (
        httpx.Response(status, json={"detail": bridge.CONTROL_DENIAL})
        if (request.url.host == "control.example.test" and request.method == "POST")
        else response
    )
    result = execute(payload, services)
    assert result["ok"] is False
    check = next(check for check in result["checks"] if check["name"] == "control_missing_credentials")
    assert check["passed"] is False
    assert check["status"] == ("ERROR" if status >= 500 or status == 302 else "FAIL")
    if status == 302:
        assert (
            len([r for r in services.calls if r.url.host == "control.example.test" and r.method == "POST"])
            == 1
        )


@pytest.mark.parametrize("target", ["control", "inference", "ui"])
def test_exact_reason_or_challenge_is_required(payload, target):
    services = Services()

    def mutate(request, response):
        selected = {
            "control": request.url.host == "control.example.test" and request.method == "POST",
            "inference": request.url.host == "worker.example.test",
            "ui": request.url.host == "ui.example.test" and not request.headers.get("authorization"),
        }[target]
        return (
            httpx.Response(
                401, json={"error": "unrelated", "detail": "unrelated"}, headers={"WWW-Authenticate": "Basic"}
            )
            if selected
            else response
        )

    services.mutate = mutate
    result = execute(payload, services)
    assert result["ok"] is False and result["status"] == "FAIL"


def test_changed_config_fails_readback_even_when_denials_are_correct(payload):
    services = Services()

    def mutate(request, response):
        if (
            request.url.host == "control.example.test"
            and request.method == "POST"
            and request.headers.get("Authorization")
        ):
            services.config["rounds"] += 1
        return response

    services.mutate = mutate
    result = execute(payload, services)
    check = next(check for check in result["checks"] if check["name"] == "control_configuration_unchanged")
    assert not check["passed"] and not result["ok"]


@pytest.mark.parametrize(
    "reason", ["submission window is still active", "unrelated revert", "not owner SECRET"]
)
def test_wrong_evm_revert_reason_cannot_count_as_guard(payload, reason):
    services = Services()
    services.revert_codes["timeout round mismatch"] = reason
    result = execute(payload, services)
    assert result["status"] == "FAIL"
    check = next(c for c in result["checks"] if c["name"] == "coordination_stale_round")
    assert not check["passed"]
    assert "SECRET" not in json.dumps(result)


@pytest.mark.parametrize(
    "error",
    [
        {"code": -32000, "message": "node unavailable"},
        {"code": -32601, "data": "0x08c379a0" + encode(["string"], ["timeout round mismatch"]).hex()},
        {"code": 3, "data": "0x08c379a0ff"},
    ],
)
def test_infrastructure_or_malformed_revert_is_error_not_pass(payload, error):
    services = Services()

    def mutate(request, response):
        if request.url.host == "rpc.example.test":
            value = json.loads(response.content)
            if "error" in value:
                value["error"] = error
                return httpx.Response(200, json=value)
        return response

    services.mutate = mutate
    result = execute(payload, services)
    assert result["status"] == "ERROR" and not result["ok"]
    assert not any(check["name"].startswith("coordination_") for check in result["checks"])


def test_successful_eth_call_means_guard_failed(payload):
    services = Services()

    def mutate(request, response):
        if request.url.host == "rpc.example.test":
            value = json.loads(response.content)
            if "error" in value:
                del value["error"]
                value["result"] = "0x"
                return httpx.Response(200, json=value)
        return response

    services.mutate = mutate
    result = execute(payload, services)
    assert result["status"] == "FAIL"
    assert all(not c["passed"] for c in result["checks"] if c["name"].startswith("coordination_"))


def test_wrong_chain_stops_before_agent_or_inference_actions(payload):
    services = Services()
    services.chain_id = "0x1"
    result = execute(payload, services)
    assert result["status"] == "ERROR"
    assert not any(request.url.path == "/api/chat" for request in services.calls)


def test_positive_control_still_checks_exact_scitt_bytes(payload):
    services = Services()
    services.cloud.statement += b"tamper"
    result = execute(payload, services)
    assert result["status"] == "ERROR" and not result["ok"]
    assert not any(check["name"] == "agent_positive_control" for check in result["checks"])


def test_network_exception_is_safe_error(payload):
    services = Services()

    def mutate(request, response):
        raise httpx.ConnectError("SECRET upstream error")

    services.mutate = mutate
    result = execute(payload, services)
    assert result["status"] == "ERROR" and not result["checks"]
    assert "SECRET" not in json.dumps(result)


@pytest.mark.parametrize(
    "update",
    [
        {"control_url": UI},
        {"control_url": "http://control.example.test"},
        {"rpc_url": RPC + "/unsafe"},
        {"manipulation": True},
        {"index": 0},
        {"timeout_seconds": 0},
        {"timeout_seconds": True},
        {"admin_token_env": "TOKEN\nOTHER"},
    ],
)
def test_bad_configuration_fails_before_http(payload, update):
    services = Services()
    with pytest.raises(cloud.BridgeError):
        execute({**payload, **update}, services)
    assert not services.calls


def test_missing_admin_secret_stops_before_control_requests(payload, monkeypatch):
    monkeypatch.delenv("SECURITY_CONTROL_TOKEN")
    services = Services()
    result = execute(payload, services)
    assert result["status"] == "ERROR"
    assert not any(request.url.host == "control.example.test" for request in services.calls)


def test_slow_stream_respects_shared_request_deadline():
    class Slow(httpx.SyncByteStream):
        def __iter__(self):
            time.sleep(0.02)
            yield b"{}"

    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=Slow()))) as client:
        with pytest.raises(cloud.BridgeError, match="deadline"):
            bridge.Requests(0.005).request(client, "GET", UI, "deadline")


def test_cli_installs_and_restores_absolute_wall_timer(payload, monkeypatch, capsys):
    import io

    monkeypatch.setattr(bridge.sys, "argv", ["bridge", "--agent-url", UI, "--scitt-url", SCITT])
    monkeypatch.setattr(
        bridge.sys, "stdin", type("Input", (), {"buffer": io.BytesIO(json.dumps(payload).encode())})()
    )
    seen = []
    monkeypatch.setattr(
        bridge.signal, "signal", lambda number, handler: seen.append((number, handler)) or "old"
    )
    monkeypatch.setattr(bridge.signal, "setitimer", lambda number, seconds: seen.append((number, seconds)))
    monkeypatch.setattr(bridge, "run", lambda *args, **kwargs: {"ok": True})
    assert bridge.main() == 0
    assert json.loads(capsys.readouterr().out) == {"ok": True}
    assert (signal.ITIMER_REAL, 120) in seen and (signal.ITIMER_REAL, 0) in seen
    assert seen[-1] == (signal.SIGALRM, "old")


@pytest.mark.parametrize("certificate_value", [b"", b"not-a-certificate", "different-key"])
def test_receiver_tls_pin_is_verified_before_any_negative_http_request(payload, certificate_value):
    services = Services()
    services.peer_override = certificate()[0] if certificate_value == "different-key" else certificate_value
    result = execute(payload, services)
    assert result["status"] == "ERROR" and not result["ok"]
    assert result["inference"]["ok"] is True  # The real bridge control still completed first.
    assert services.connect_count == services.closed_count == 1
    assert services.sent_http_count == 0
    assert not any(check["name"].startswith("inference_") for check in result["checks"])


def test_receiver_certificate_rotation_is_checked_on_every_connection(payload):
    services = Services()
    alternate = certificate()[0]

    def mutate(request, response):
        if request.url.host == "worker.example.test":
            services.peer_override = alternate
        return response

    services.mutate = mutate
    result = execute(payload, services)
    assert result["status"] == "ERROR"
    assert services.connect_count == 2 and services.sent_http_count == 1
    checks = [check for check in result["checks"] if check["name"].startswith("inference_")]
    assert len(checks) == 1 and checks[0]["passed"] is True


def test_receiver_reconnects_after_dropped_handshake_before_sending_request(payload, monkeypatch):
    services = Services()
    connect = Connection.connect

    def connect_with_first_drop(connection):
        connect(connection)
        if services.connect_count == 1:
            assert services.sent_http_count == 0
            raise ssl.SSLEOFError("peer closed the handshake")

    monkeypatch.setattr(Connection, "connect", connect_with_first_drop)
    result = execute(payload, services)
    assert result["status"] == "PASS"
    assert services.connect_count == services.closed_count == 7
    assert services.sent_http_count == 6


def test_pinned_transport_rejects_real_credentials_and_changed_origin_before_connect():
    called = []
    transport = bridge.PinnedReceiverTransport(
        RECEIVER, "ab" * 32, bridge.Requests(10), connection_factory=lambda *a, **kw: called.append(kw)
    )
    for url, headers in (
        (RECEIVER + "/v1/models/fetch", {"Authorization": "Bearer real-token"}),
        (RECEIVER + "/v1/models/fetch", {"Cookie": "secret"}),
        ("https://attacker.test/v1/models/fetch", {}),
    ):
        with pytest.raises(cloud.BridgeError):
            transport.handle_request(httpx.Request("POST", url, headers=headers))
    assert called == []


def test_receiver_binding_mismatch_is_not_accepted_from_authenticated_agent(payload):
    services = Services()
    for result in services.cloud.results:
        result["tool_receipt"]["attestation_session"]["receiver_origin"] = "https://other-worker.example.test"
    for record in services.cloud.records:
        if "receiver_origin" in record.get("verification", {}):
            record["verification"]["receiver_origin"] = "https://other-worker.example.test"
    result = execute(payload, services)
    assert result["status"] == "ERROR"
    assert result["error"]["stage"] == "security-receiver-pin"
    assert services.sent_http_count == 0


def test_pinned_transport_with_real_loopback_tls_and_connection_close(tmp_path, monkeypatch):
    """Exercise stdlib TLS/HTTP framing locally; never contact a cloud service."""
    import ssl
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from cryptography.hazmat.primitives.serialization import NoEncryption, PrivateFormat

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "local test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(2)
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    certificate_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    certificate_path.write_bytes(cert.public_bytes(Encoding.PEM))
    key_path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate_path, key_path)
    observed = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            observed.append(self.path)
            body = b'{"error":"Invalid attested agent authorization"}'
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # Keep the offline guard for every destination except this local socket.
            # Permit socket connections only to this exact loopback listener.
            import _socket

            def local_connect(sock, destination):
                assert destination[0] == "127.0.0.1" and destination[1] == server.server_port
                return _socket.socket.connect(sock, destination)

            monkeypatch.setattr(socket.socket, "connect", local_connect)

            def local_create_connection(destination, timeout=None, source_address=None):
                connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                connection.settimeout(timeout)
                if source_address:
                    connection.bind(source_address)
                connection.connect(destination)
                return connection

            monkeypatch.setattr(socket, "create_connection", local_create_connection)
            origin = f"https://127.0.0.1:{server.server_port}"
            pin = bridge.sha(key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))
            transport = bridge.PinnedReceiverTransport(origin, pin, bridge.Requests(5))
            with httpx.Client(transport=transport, trust_env=False) as client:
                response = client.get(origin + "/v1/jobs/fixture")
            assert response.status_code == 401
            assert response.json() == {"error": bridge.INFERENCE_DENIAL}
            assert observed == ["/v1/jobs/fixture"]
        finally:
            server.shutdown()
            thread.join(timeout=3)
