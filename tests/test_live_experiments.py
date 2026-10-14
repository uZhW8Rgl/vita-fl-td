"""Driver-oracle tests only; genuine Phala cases are separate campaigns."""

import json
from types import SimpleNamespace

import httpx
import pytest
import yaml
from eth_abi import encode

from vita_fl_td import live_contract_experiments as contracts
from vita_fl_td import live_fault_experiments as faults
from vita_fl_td.results import CheckFailed, Results


def test_fault_catalog_cannot_silently_omit_dependency_case(tmp_path):
    path = tmp_path / "fault.yaml"
    value = {"schema_version": 1, "scenario": "live-fault-integrity", "target": {"cases": list(faults.CASES)}}
    path.write_text(yaml.safe_dump(value))
    assert len(faults.load(path).target["cases"]) == 7
    value["target"]["cases"].remove("appraisal_unavailable")
    path.write_text(yaml.safe_dump(value))
    with pytest.raises(ValueError, match="Complete live fault matrix"):
        faults.load(path)


def test_network_fault_requires_real_loopback_resolution_and_attempt_binding(monkeypatch):
    monkeypatch.setattr(faults.cloud, "_credentials", lambda url: None)
    for change in ({"resolved_only_loopback": False}, {"challenge": "other"}):

        def handler(request):
            return httpx.Response(
                200,
                json={
                    "case": "appraisal_unavailable",
                    "challenge": "a" * 64,
                    "resolved_only_loopback": True,
                    **change,
                },
            )

        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            with pytest.raises(ValueError):
                faults.network(
                    client, {"agent_url": "https://agent.invalid"}, "appraisal_unavailable", "a" * 64
                )


def test_rejection_requires_mined_revert_and_exact_historical_guard(tmp_path):
    config = contracts.LiveContractConfig("live-contract-matrix", {})
    result = Results(tmp_path / "expected", config)
    experiment = object.__new__(contracts.Experiment)
    experiment.result = result
    seen = []

    def handler(request):
        payload = json.loads(request.content)
        seen.append(payload)
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": payload["id"],
                "error": {
                    "data": "0x08c379a0" + encode(["string"], ["Caller is not the current aggregator"]).hex()
                },
            },
        )

    with httpx.Client(base_url="https://rpc.invalid", transport=httpx.MockTransport(handler)) as client:
        experiment.chain = SimpleNamespace(sequence=0, http=client)
        tx = {
            "mined_receipt": {"status": "0x0", "blockNumber": "0xa"},
            "call": {"to": "0x" + "12" * 20, "data": "0x1234"},
        }
        experiment.reject("former", tx, "Caller is not the current aggregator")
        assert seen[-1]["params"][-1] == "0x9"
        with pytest.raises(CheckFailed):
            experiment.reject("wrong-guard", tx, "action key not registered")


def test_successful_transaction_cannot_be_labelled_guard_rejection(tmp_path):
    config = contracts.LiveContractConfig("live-contract-matrix", {})
    experiment = object.__new__(contracts.Experiment)
    experiment.result = Results(tmp_path / "successful", config)
    with pytest.raises(CheckFailed):
        experiment.reject(
            "false-reject", {"mined_receipt": {"status": "0x1", "blockNumber": "0xa"}}, "any reason"
        )


def test_mutable_contract_image_is_refused(tmp_path):
    path = tmp_path / "contract.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "scenario": "live-contract-matrix",
                "target": {
                    "images": {
                        "approved": "ghcr.io/example/image:latest",
                        "unapproved": "ghcr.io/example/image@sha256:" + "ab" * 32,
                    }
                },
            }
        )
    )
    with pytest.raises(ValueError, match="Immutable image"):
        contracts.load(path)


def test_stale_compiled_source_is_refused_before_any_deployment(tmp_path):
    from eth_utils import keccak

    root = tmp_path / "vita/smart_contracts"
    source = root / "src/core/AggregationPolicy.sol"
    source.parent.mkdir(parents=True)
    source.write_text("contract AggregationPolicy { /* current */ }")
    artifacts = tmp_path / "build/AggregationPolicy.sol"
    artifacts.mkdir(parents=True)
    artifact = {
        "metadata": {
            "sources": {"src/core/AggregationPolicy.sol": {"keccak256": "0x" + keccak(b"old source").hex()}}
        },
        "bytecode": {"object": "0x6000"},
    }
    (artifacts / "AggregationPolicy.json").write_text(json.dumps(artifact))
    experiment = object.__new__(contracts.Experiment)
    experiment.target = {"contract_artifacts": str(tmp_path / "build"), "vita_repo": str(tmp_path / "vita")}
    calls = []
    experiment.owner_tx = lambda **args: calls.append(args)
    with pytest.raises(ValueError, match="Compiled source differs"):
        experiment.deploy("AggregationPolicy", [], [])
    assert calls == []
