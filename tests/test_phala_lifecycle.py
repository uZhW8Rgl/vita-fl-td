import json

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vita_fl_td.phala_lifecycle import PhalaLifecycle, encrypt_environment


def test_environment_envelope_matches_dstack_wire_format():
    receiver = X25519PrivateKey.generate()
    public = receiver.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    sealed = bytes.fromhex(encrypt_environment({"PRIVATE_KEY": "test-secret"}, public))
    key = receiver.exchange(X25519PublicKey.from_public_bytes(sealed[:32]))
    decoded = AESGCM(key).decrypt(sealed[32:44], sealed[44:], None)
    assert json.loads(decoded) == {"env": [{"key": "PRIVATE_KEY", "value": "test-secret"}]}
    assert b"test-secret" not in sealed


def test_async_create_does_not_treat_zero_placeholder_as_a_cvm_identifier():
    key = X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    requests = []

    def handle(request):
        body = json.loads(request.content)
        requests.append(body)
        if "name" in body:
            return httpx.Response(
                200,
                json={
                    "app_id": "a" * 40,
                    "compose_hash": "b" * 64,
                    "app_env_encrypt_pubkey": key,
                    "token": "commit-token",
                },
            )
        assert body["token"] == "commit-token"
        assert "test-secret" not in request.content.decode()
        return httpx.Response(202, json={"id": 0})

    client = httpx.Client(
        base_url="https://cloud-api.phala.com/api/v1", transport=httpx.MockTransport(handle)
    )
    api = PhalaLifecycle("test-key", client=client)
    assert api.create(
        "chapter7-test", {"docker_compose_file": "services: {}"}, {"PRIVATE_KEY": "test-secret"}
    ) == ("app_" + "a" * 40, "a" * 40)
    assert len(requests) == 2


def test_stop_waits_for_provider_operation_before_start(monkeypatch):
    monkeypatch.setattr("vita_fl_td.phala_lifecycle.time.sleep", lambda _: None)
    state = {"status": "running", "in_progress": False, "pending_reads": 0}
    operations = []

    def handle(request):
        if request.method == "POST":
            assert state["in_progress"] is False
            action = request.url.path.rsplit("/", 1)[1]
            operations.append(action)
            state.update(
                status="stopped" if action == "stop" else "running", in_progress=True, pending_reads=2
            )
            return httpx.Response(200, json={})
        if request.url.path.endswith("/state"):
            return httpx.Response(200, json={"status": state["status"]})
        result = {"status": state["status"], "in_progress": state["in_progress"]}
        if state["pending_reads"]:
            state["pending_reads"] -= 1
            if not state["pending_reads"]:
                state["in_progress"] = False
        return httpx.Response(200, json=result)

    api = PhalaLifecycle(
        "test",
        client=httpx.Client(
            base_url="https://cloud-api.phala.com/api/v1", transport=httpx.MockTransport(handle)
        ),
    )
    api.power("cvm-test", "stop")
    api.power("cvm-test", "start")
    assert operations == ["stop", "start"]
    assert state["status"] == "running" and not state["in_progress"]


def test_fault_controller_waits_for_control_plane_operation(monkeypatch):
    from vita_fl_td.faults import PhalaFaultController

    monkeypatch.setattr("vita_fl_td.faults.time.sleep", lambda _: None)
    state = {"status": "running", "in_progress": False, "pending": 0}
    posts = []

    def request(method, path):
        if method == "POST":
            assert not state["in_progress"]
            posts.append(path)
            state.update(
                status="stopped" if path.endswith("stop") else "running", in_progress=True, pending=2
            )
            return {}
        if path.endswith("/state"):
            return {"status": state["status"]}
        result = {"status": state["status"], "in_progress": state["in_progress"]}
        if state["pending"]:
            state["pending"] -= 1
            if not state["pending"]:
                state["in_progress"] = False
        return result

    controller = PhalaFaultController("test", ["cvm-test"], request=request, wait_for_control_plane=True)
    controller.pause("cvm-test")
    controller.resume("cvm-test")
    assert posts == ["/cvms/cvm-test/stop", "/cvms/cvm-test/start"]
    assert not state["in_progress"]


@pytest.mark.parametrize("unchanged", [False, True])
def test_deployment_environment_update_is_identity_bound_and_encrypted(monkeypatch, unchanged):
    receiver = X25519PrivateKey.generate()
    public = receiver.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    identity = {"cvm_id": "cvm-test", "app_id": "a" * 40, "name": "retained-runtime"}
    calls = []

    def handle(request):
        calls.append(request)
        if request.url.path.endswith("/provision"):
            return httpx.Response(
                200,
                json={"app_id": identity["app_id"], "compose_hash": "b" * 64, "compose_unchanged": unchanged},
            )
        if "/kms/" in request.url.path:
            return httpx.Response(200, json={"public_key": public, "signature": "unused-api-envelope"})
        if request.method == "PATCH":
            assert request.url.path.endswith("/envs" if unchanged else "/compose_file")
            body = json.loads(request.content)
            sealed = bytes.fromhex(body["encrypted_env"])
            key = receiver.exchange(X25519PublicKey.from_public_bytes(sealed[:32]))
            raw = AESGCM(key).decrypt(sealed[32:44], sealed[44:], None)
            assert json.loads(raw) == {
                "env": [
                    {"key": "SECOND", "value": "another-private-value"},
                    {"key": "SECRET", "value": "test-private-value"},
                ]
            }
            assert body["env_keys"] == ["SECRET", "SECOND"]
            assert b"test-private-value" not in request.content
            return httpx.Response(202)
        return httpx.Response(200, json={**identity, "kms_type": "PHALA"})

    api = PhalaLifecycle(
        "test",
        client=httpx.Client(
            base_url="https://cloud-api.phala.com/api/v1", transport=httpx.MockTransport(handle)
        ),
    )
    monkeypatch.setattr(api, "wait_idle", lambda _: None)
    api.update_with_environment(
        identity,
        {"allowed_envs": ["SECRET", "SECOND"]},
        {"SECOND": "another-private-value", "SECRET": "test-private-value"},
    )
    with pytest.raises(ValueError, match="identity changed"):
        api.update_with_environment(
            {**identity, "name": "other"}, {"allowed_envs": ["SECRET"]}, {"SECRET": "test-private-value"}
        )
    assert len([r for r in calls if r.method == "PATCH"]) == 1


def test_image_update_waits_for_previous_and_new_provider_operation(monkeypatch):
    phases = []

    def handle(request):
        if request.method == "GET":
            assert phases == ["idle-before"]
            return httpx.Response(200, json={"docker_compose_file": "old"})
        if request.method == "POST":
            return httpx.Response(200, json={"compose_hash": "new-hash"})
        phases.append("commit")
        return httpx.Response(202)

    api = PhalaLifecycle(
        "test",
        client=httpx.Client(
            base_url="https://cloud-api.phala.com/api/v1", transport=httpx.MockTransport(handle)
        ),
    )

    def idle(cvm, **kwargs):
        assert cvm == "cvm-test" and kwargs["expected"] == "running"
        phases.append("idle-after" if phases else "idle-before")

    monkeypatch.setattr(api, "wait_idle", idle)
    assert api.update("cvm-test", {"docker_compose_file": "new"}) is True
    assert phases == ["idle-before", "commit", "idle-after"]


@pytest.mark.parametrize("restore", [False, True])
def test_baseline_recovers_approved_image_after_a_failed_previous_variant(tmp_path, monkeypatch, restore):
    import vita_fl_td.phala_lifecycle as lifecycle

    state = {
        "name": "chapter7-key-owned",
        "app_id": "a" * 40,
        "cvm_id": "cvm-owned",
        "origin": "https://test.example",
        "images": {"approved-a": "repo@sha256:" + "11" * 32},
    }
    file = tmp_path / "lifecycle.json"
    file.write_text(json.dumps(state))
    monkeypatch.setenv("TEST_PROBE_TOKEN", "test-token")
    monkeypatch.setenv("PHALA_CLOUD_API_KEY", "test-api")
    operations = []

    class API:
        def __init__(self, *args):
            pass

        def request(self, *args):
            return state

        def update(self, cvm, compose):
            assert cvm == state["cvm_id"] and state["images"]["approved-a"] in compose["docker_compose_file"]
            operations.append("restore-approved-image")
            return True

        def close(self):
            pass

    monkeypatch.setattr(lifecycle, "PhalaLifecycle", API)
    monkeypatch.setattr(
        lifecycle, "set_expected_image", lambda cfg, image: operations.append("restore-approved-policy")
    )
    monkeypatch.setattr(lifecycle, "wait_ready", lambda *args, **kwargs: {"process_instance_id": "old"})
    payload = {
        "case": "baseline",
        "challenge": "b" * 64,
        "configuration": {"lifecycle_file": str(file), "probe_token_env": "TEST_PROBE_TOKEN"},
    }
    result = lifecycle.operation(payload, restore=restore)
    assert operations == ["restore-approved-policy", "restore-approved-image"]
    assert result["restored" if restore else "ready"] is True
