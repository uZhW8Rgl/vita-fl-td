"""Verified remote transport and authenticated distribution of the SCITT CA."""

from __future__ import annotations

import ipaddress
import os
import re
import ssl
from pathlib import Path
from urllib.parse import urlsplit

import httpx

PHALA_LOG_HOST = re.compile(r"([0-9a-fA-F]{40})-8000s\.(.+\.phala\.network)")
MAX_CERTIFICATE_BYTES = 64 * 1024


def require_secure_url(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.port == 0
        or any(c.isspace() for c in value)
    ):
        raise ValueError("Endpoint must use HTTP(S) without credentials, query or fragment")
    try:
        local = ipaddress.ip_address(parsed.hostname).is_loopback
    except ValueError:
        local = parsed.hostname.lower() == "localhost"
    if parsed.scheme == "http" and not local:
        raise ValueError("Remote endpoints require HTTPS; HTTP is loopback-only")
    return value.rstrip("/")


def client_context() -> ssl.SSLContext:
    return ssl.create_default_context(cafile=os.environ.get("VITA_FL_CA_CERT") or None)


def verified_client(**kwargs) -> httpx.Client:
    if "base_url" in kwargs:
        require_secure_url(str(kwargs["base_url"]))

    def check_request(request):
        # Parameters are already encoded by HTTPX; validate the destination,
        # including requests made without a base URL.
        require_secure_url(str(request.url.copy_with(query=None)))

    return httpx.Client(
        verify=client_context(),
        trust_env=False,
        follow_redirects=False,
        event_hooks={"request": [check_request]},
        **kwargs,
    )


def scitt_context(origin: str) -> ssl.SSLContext:
    require_secure_url(origin)
    if urlsplit(origin).scheme != "https":
        raise ValueError("SCITT requires HTTPS")
    path = os.environ.get("SCITT_CA_CERT", "")
    parsed = urlsplit(origin)
    match = PHALA_LOG_HOST.fullmatch(parsed.hostname or "")
    explicit = os.environ.get("SCITT_CA_URL", "")
    if path:
        pem = Path(path).read_bytes()
    elif explicit or match:
        if explicit:
            ca = urlsplit(explicit)
            if (
                ca.scheme != "https"
                or not ca.hostname
                or ca.path not in {"", "/"}
                or ca.query
                or ca.fragment
                or ca.username
                or ca.password
                or ca.port == 0
            ):
                raise ValueError("SCITT_CA_URL must be an HTTPS origin")
            endpoint = explicit.rstrip("/") + "/service-cert.pem"
        else:
            if parsed.port is not None:
                raise ValueError("Managed SCITT origin must use the gateway HTTPS port")
            endpoint = f"https://{match[1]}-8002.{match[2]}/service-cert.pem"
        # This fixed, locally configured origin is authenticated with Web PKI.
        # No UI credentials or receipt-controlled URL is used for distribution.
        with httpx.Client(verify=True, trust_env=False, follow_redirects=False, timeout=10) as client:
            with client.stream("GET", endpoint) as response:
                if response.status_code != 200:
                    raise ValueError("SCITT certificate distribution failed")
                chunks, size = [], 0
                for chunk in response.iter_bytes():
                    size += len(chunk)
                    if size > MAX_CERTIFICATE_BYTES:
                        raise ValueError("SCITT certificate exceeds size limit")
                    chunks.append(chunk)
                pem = b"".join(chunks)
    else:
        return client_context()
    if not pem or len(pem) > MAX_CERTIFICATE_BYTES or b"PRIVATE KEY" in pem:
        raise ValueError("Invalid SCITT public certificate")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cadata=pem.decode("ascii"))
    return context
