"""Local adapter checks; these tests do not claim hardware verification."""

import json
from dataclasses import replace

import httpx
import pytest

from vita_fl_td import broker_key_experiment as broker


def config(tmp_path):
    return broker.Config(
        vita_repo=str(tmp_path),
        settings_file=str(tmp_path / "settings.json"),
        policy_file=str(tmp_path / "policy.json"),
        state_file=str(tmp_path / "state.json"),
        service_url="https://keys.example",
        original_image="ghcr.io/uzhw8rgl/master-thesis-dfl-worker@sha256:" + "11" * 32,
        replacement_image="ghcr.io/uzhw8rgl/master-thesis-dfl-worker@sha256:" + "22" * 32,
    )


def test_distinct_pinned_images_required(tmp_path):
    cfg = config(tmp_path)
    cfg.validate()
    with pytest.raises(ValueError):
        replace(cfg, replacement_image=cfg.original_image).validate()
    with pytest.raises(ValueError):
        replace(cfg, original_image="worker:latest").validate()


def test_unrelated_cloud_app_cannot_be_managed():
    class Api:
        def request(self, *_):
            return {"name": "unrelated-app", "app_id": "11" * 20}

    with pytest.raises(ValueError, match="identity"):
        broker.identity(Api(), {"name": "chapter7-broker-test", "app_id": "11" * 20, "cvm_id": "cvm_test"})
    with pytest.raises(ValueError, match="Dedicated"):
        broker.identity(Api(), {"name": "production-app"})


def test_missing_transaction_receipt_is_polled_not_misreported_as_failure(monkeypatch):
    receipts = iter([None, {"status": "0x1"}])
    seen = []
    settings = {"policy": "0x" + "11" * 20, "codeHash": "0x" + broker.keccak(b"test code").hex()}

    def rpc(_settings, method, _params):
        seen.append(method)
        return (
            {
                "eth_chainId": "0x7a69",
                "eth_getCode": "0x" + b"test code".hex(),
                "eth_accounts": ["0x" + "22" * 20],
                "eth_sendTransaction": "0xtransaction",
            }.get(method)
            if method != "eth_getTransactionReceipt"
            else next(receipts)
        )

    monkeypatch.setattr(broker, "rpc", rpc)
    monkeypatch.setattr(broker.time, "sleep", lambda _: None)
    assert broker.authorise(settings, "0x" + "33" * 20, "44" * 20, "55" * 32) == "0xtransaction"
    assert seen.count("eth_getTransactionReceipt") == 2


def test_service_outage_is_inconclusive_never_a_key_denial(tmp_path, monkeypatch):
    original_client = httpx.Client

    def failure(_request):
        return httpx.Response(503, json={"error": "PROBE_INCONCLUSIVE"})

    monkeypatch.setattr(
        broker.httpx, "Client", lambda **kw: original_client(transport=httpx.MockTransport(failure), **kw)
    )
    with pytest.raises(httpx.HTTPStatusError):
        broker.observe(
            config(tmp_path), {"url": "https://probe.example"}, "private-test-token", None, "attack", "unused"
        )


def test_replayed_observation_rejected_before_appraisal(tmp_path):
    claims = {"challenge": "old challenge"}
    with pytest.raises(ValueError, match="Fresh"):
        broker.appraise(
            {"claims_json": json.dumps(claims), "claims": claims},
            "new challenge",
            config=config(tmp_path),
            state={},
            image="unused",
        )


def test_cleanup_waits_for_actual_disappearance(monkeypatch):
    state = {"name": "chapter7-broker-owned", "app_id": "11" * 20, "cvm_id": "cvm_test"}

    class Api:
        reads = 0
        deleted = False

        def wait_idle(self, *_args, **_kwargs):
            pass

        def request(self, method, path):
            if method == "DELETE":
                self.deleted = True
                return None
            if path != "/cvms":
                return state
            self.reads += 1
            return [state] if self.reads == 1 else []

    api = Api()
    monkeypatch.setattr(broker.time, "sleep", lambda _: None)
    broker.cleanup(api, state)
    assert api.deleted and api.reads == 2


def test_remote_runtime_requires_pinned_app_and_forbids_unlocked_admin_methods():
    settings = {"rpcUrl": "https://" + "ab" * 20 + "-8545.dstack-pha-prod9.phala.network"}
    with pytest.raises(ValueError, match="identity"):
        broker.rpc(settings, "eth_chainId", [])
    settings["runtimeAppId"] = "ab" * 20
    with pytest.raises(ValueError, match="read-only"):
        broker.rpc(settings, "eth_sendTransaction", [{}])
    settings["runtimeAppId"] = "cd" * 20
    with pytest.raises(ValueError, match="identity"):
        broker.rpc(settings, "eth_getCode", [])


def test_v2_probe_uses_explicit_remote_rpc_and_command(tmp_path):
    cfg = replace(config(tmp_path), protocol="onchain-v2")
    settings = {
        "registry": "0x" + "33" * 20,
        "policy": "0x" + "44" * 20,
        "serviceId": "55" * 32,
        "rpcUrl": "https://pinned-runtime.example",
    }
    app = broker.document(cfg, settings, cfg.original_image, "0x" + "66" * 20)
    worker = broker.yaml.safe_load(app["docker_compose_file"])["services"]["dfl-worker"]
    assert worker["environment"]["KEY_SERVICE_PROTOCOL"] == "onchain-v2"
    assert worker["environment"]["RPC_URL"] == settings["rpcUrl"]
    assert worker["command"] == ["node", "/evaluation/phala-broker-probe/server.mjs"]
    assert worker["volumes"][-1] == "participant-key-state:/var/lib/vita-fl"
    # Solidity's deliberately narrow YAML parser requires the empty mapping
    # spelling, rather than an explicit YAML null scalar.
    assert "  participant-key-state:\n" in app["docker_compose_file"]
    assert "participant-key-state: null" not in app["docker_compose_file"]


def test_v3_probe_binds_independent_service_policy_to_measured_configuration(tmp_path):
    cfg = replace(config(tmp_path), protocol="onchain-v3")
    with pytest.raises(ValueError, match="Independent service trust policy"):
        cfg.validate()
    policy = {"origin": cfg.service_url, "composeHash": "ab" * 32}
    policy_path = tmp_path / "service-policy.json"
    policy_path.write_text(json.dumps(policy))
    cfg = replace(cfg, service_trust_policy_file=str(policy_path))
    cfg.validate()
    settings = {
        "registry": "0x" + "33" * 20,
        "policy": "0x" + "44" * 20,
        "serviceId": "55" * 32,
        "rpcUrl": "https://pinned-runtime.example",
    }
    app = broker.document(cfg, settings, cfg.original_image, "0x" + "66" * 20)
    worker = broker.yaml.safe_load(app["docker_compose_file"])["services"]["dfl-worker"]
    assert worker["environment"]["KEY_SERVICE_PROTOCOL"] == "onchain-v3"
    assert json.loads(worker["environment"]["KEY_SERVICE_TRUST_POLICY"]) == policy
    policy["origin"] = "https://substituted.example"
    policy_path.write_text(json.dumps(policy))
    with pytest.raises(ValueError, match="origin mismatch"):
        broker.document(cfg, settings, cfg.original_image, "0x" + "66" * 20)
