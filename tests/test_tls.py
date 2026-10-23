"""Real TLS failures and authenticated SCITT certificate distribution."""

import http.server
import ipaddress
import ssl
import threading
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from vita_fl_td import tls


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    for name in ("VITA_FL_CA_CERT", "SCITT_CA_CERT", "SCITT_CA_URL"):
        monkeypatch.delenv(name, raising=False)


def certificate(tmp_path, fault):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TLS test log")])
    now = datetime.now(timezone.utc)
    san = (
        x509.DNSName("wrong.example")
        if fault == "hostname"
        else x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=2))
        .not_valid_after(now - timedelta(days=1) if fault == "expired" else now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([san]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    return cert_path, key_path


@pytest.mark.parametrize("fault", [None, "hostname", "expired", "untrusted"])
def test_scitt_real_tls_accepts_only_a_valid_trusted_peer(tmp_path, monkeypatch, fault):
    cert, key = certificate(tmp_path, fault)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"authenticated log")

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    if fault != "untrusted":
        monkeypatch.setenv("SCITT_CA_CERT", str(cert))
    url = f"https://127.0.0.1:{server.server_port}"
    try:
        with httpx.Client(verify=tls.scitt_context(url), trust_env=False) as client:
            if fault:
                with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
                    client.get(url)
            else:
                assert client.get(url).text == "authenticated log"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_scitt_bootstrap_uses_verified_gateway_and_no_credentials(tmp_path):
    cert, _ = certificate(tmp_path, None)
    origin = "https://0123456789012345678901234567890123456789-8000s.dstack-test.phala.network"
    seen = []
    original = httpx.Client

    def handle(request):
        seen.append(request)
        assert "authorization" not in request.headers and "cookie" not in request.headers
        return httpx.Response(200, content=cert.read_bytes())

    def client(**options):
        assert options["verify"] is True and options["follow_redirects"] is False
        return original(**options, transport=httpx.MockTransport(handle))

    with patch.object(tls.httpx, "Client", client):
        context = tls.scitt_context(origin)
    assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
    assert str(seen[0].url) == origin.replace("-8000s.", "-8002.") + "/service-cert.pem"


@pytest.mark.parametrize("status,raw", [(302, b""), (200, b"invalid"), (200, b"x" * 65537)])
def test_scitt_bootstrap_does_not_fall_back(status, raw):
    original = httpx.Client
    with patch.object(
        tls.httpx,
        "Client",
        lambda **kw: original(
            **kw,
            transport=httpx.MockTransport(
                lambda request: httpx.Response(
                    status, content=raw, headers={"location": "https://attacker.example"}
                )
            ),
        ),
    ):
        with pytest.raises((ValueError, ssl.SSLError)):
            tls.scitt_context(
                "https://0123456789012345678901234567890123456789-8000s.dstack-test.phala.network"
            )


@pytest.mark.parametrize("url", ["http://control.example", "http://10.0.0.1:8545", "http://127.0.0.1.evil"])
def test_remote_http_rejected_even_without_base_url(url):
    with tls.verified_client() as client:
        with pytest.raises(ValueError, match="HTTPS"):
            client.get(url)
