"""Exercise HTTP/RPC boundaries using independently encoded contract replies."""

import json

import httpx
import pytest
from eth_abi import decode, encode
from eth_utils import keccak

from vita_fl_td.clients import Budget, Chain, Control
from vita_fl_td.config import Config
from vita_fl_td.results import ScenarioTimeout

GM = "0x" + "11" * 20
POLICY = "0x" + "22" * 20
SELECTION = "0x" + "33" * 20
AGGREGATOR = "0x" + "44" * 20
ACTION_KEY = "0x" + "55" * 20
ROOT, POLICY_HASH = b"\xaa" * 32, b"\xbb" * 32


def selector(signature):
    return "0x" + keccak(text=signature)[:4].hex()


class ContractRPC:
    """Fixture wire types follow GMStorage/AggregationPolicy Solidity getters.

    Deliberately independent of clients.POLICY_TYPES/EVIDENCE_TYPES: changing the
    driver's field order or integer widths must not silently change the fixture.
    """

    def __init__(self):
        self.requests = []
        self.code = "0x60006000"
        self.answers = {
            selector("aggregation_policy_address()"): (["address"], [POLICY]),
            selector("aggregator_selection_address()"): (["address"], [SELECTION]),
            selector("device_registry_address()"): (["address"], ["0x" + "66" * 20]),
            selector("getRound()"): (["uint256"], [7]),
            selector("getCompletedRoundCount()"): (["uint256"], [5]),
            selector("getCurrentAggregator()"): (["address"], [AGGREGATOR]),
            selector("lastSelectionRound()"): (["uint256"], [7]),
            selector("getGlobalModel()"): (["string"], ["bafy-final-model"]),
            selector("roundCompleted(uint256)"): (["bool"], [False]),
            selector("roundAborted(uint256)"): (["bool"], [True]),
            selector("getRoundPolicy(uint256)"): (
                [
                    "bool",
                    "bool",
                    "uint64",
                    "uint64",
                    "uint32",
                    "uint32",
                    "uint64",
                    "bytes32",
                    "bytes32",
                    "uint16",
                    "bytes32",
                    "bytes32",
                ],
                [True, True, 1000, 1045, 5, 2, 9, b"\x01" * 32, b"\x02" * 32, 250, POLICY_HASH, ROOT],
            ),
            selector("getAggregationEvidence(uint256)"): (
                [
                    "bool",
                    "address",
                    "address",
                    "uint256",
                    "bytes32",
                    "uint256",
                    "bytes32",
                    "bytes32",
                    "bytes32",
                    "bytes32",
                    "bytes32",
                    "bytes32",
                    "bytes",
                ],
                [
                    True,
                    AGGREGATOR,
                    ACTION_KEY,
                    17,
                    ROOT,
                    2,
                    b"\x01" * 32,
                    POLICY_HASH,
                    b"\x03" * 32,
                    b"\x04" * 32,
                    b"\x05" * 32,
                    b"\x06" * 32,
                    b"\x07" * 65,
                ],
            ),
            selector("getFinalizedModelBundle()"): (
                ["string", "string", "string", "address", "uint256", "bytes"],
                ["bafy-final-model", "bafy-signature", "bafy-key-bundle", AGGREGATOR, 6, b"\x08" * 64],
            ),
        }

    def __call__(self, request):
        payload = json.loads(request.content)
        self.requests.append(payload)
        method, params = payload["method"], payload["params"]
        if method == "eth_call":
            data = params[0]["data"]
            method_selector = data[:10]
            types, values = self.answers[method_selector]
            if len(data) > 10:
                (round_number,) = decode(["uint256"], bytes.fromhex(data[10:]))
                terminal_flags = {selector("roundCompleted(uint256)"), selector("roundAborted(uint256)")}
                if method_selector in terminal_flags and round_number == 7:
                    values = [False]
                else:
                    assert round_number == 3
            result = "0x" + encode(types, values).hex()
        elif method == "eth_getCode":
            result = self.code
        elif method == "eth_chainId":
            result = "0x7a69"
        elif method == "eth_blockNumber":
            result = "0x2a"
        elif method == "eth_getLogs":
            result = [{"blockNumber": "0x29", "topics": [], "data": "0x"}]
        else:
            raise AssertionError(f"unexpected RPC operation {method}")
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": payload["id"], "result": result})


@pytest.fixture
def rpc_chain():
    rpc = ContractRPC()
    chain = Chain(Config(gm_storage_address=GM), Budget(30), transport=httpx.MockTransport(rpc))
    yield rpc, chain
    chain.close()


def test_real_abi_dynamic_fields_and_input_set_decode(rpc_chain):
    rpc, chain = rpc_chain
    identity = chain.connect()
    assert identity["chain_id"] == 31337
    assert identity["aggregation_policy"] == POLICY
    policy = chain.policy(3)
    evidence = chain.evidence(3)
    assert policy["target"] == 5
    assert policy["accepted"] == 2
    assert policy["version"] == 9
    assert policy["max_loss"] == 250
    assert policy["input_root"] == "0x" + ROOT.hex()
    assert evidence["input_count"] == 2
    assert evidence["policy_hash"] == "0x" + POLICY_HASH.hex()
    assert evidence["action_key"] == ACTION_KEY
    assert evidence["signature"] == "0x" + (b"\x07" * 65).hex()
    final = chain.finalized()
    assert final["model"] == "bafy-final-model"
    assert final["model_round"] == 6
    assert final["key_bundle"] == "bafy-key-bundle"
    assert final["publisher_key"] == "0x" + (b"\x08" * 64).hex()
    assert [r["id"] for r in rpc.requests] == list(range(1, len(rpc.requests) + 1))


def test_snapshot_pins_all_reads_to_one_block_and_keeps_abort_separate(rpc_chain):
    rpc, chain = rpc_chain
    chain.connect()
    rpc.requests.clear()
    state = chain.snapshot(3)
    assert state["round"] == 7
    assert state["completed"] == 5  # aborted attempts did not increment successes
    assert state["target_round"] == 3
    assert state["target_aborted"] is True
    assert state["target_completed"] is False
    assert state["current_aborted"] is False
    assert state["current_completed"] is False
    calls = [r for r in rpc.requests if r["method"] == "eth_call"]
    assert len(calls) >= 8
    assert {r["params"][1] for r in calls} == {"0x2a"}
    assert {r["params"][0]["to"] for r in calls} == {GM, POLICY, SELECTION}


def test_log_query_is_restricted_to_system_contracts(rpc_chain):
    rpc, chain = rpc_chain
    chain.connect()
    assert chain.logs("0x10", "0x20")[0]["blockNumber"] == "0x29"
    assert rpc.requests[-1]["params"] == [
        {
            "address": [GM, POLICY, SELECTION],
            "fromBlock": "0x10",
            "toBlock": "0x20",
        }
    ]


def test_connect_rejects_an_undeployed_contract(rpc_chain):
    rpc, chain = rpc_chain
    rpc.code = "0x"
    with pytest.raises(RuntimeError, match="no deployed code"):
        chain.connect()
    assert len(rpc.requests) == 1


@pytest.mark.parametrize(
    "response",
    [
        {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "reverted"}},
        {"jsonrpc": "2.0", "id": 99, "result": "0x1"},
        {"jsonrpc": "2.0", "id": 1},
    ],
)
def test_rpc_errors_and_wrong_request_ids_cannot_look_successful(response):
    chain = Chain(
        Config(gm_storage_address=GM),
        Budget(30),
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json=response)),
    )
    try:
        with pytest.raises(RuntimeError, match="JSON-RPC"):
            chain.rpc("eth_blockNumber", [])
    finally:
        chain.close()


def test_control_preserves_credentials_config_and_export_bytes(monkeypatch):
    monkeypatch.setenv("TD_TEST_TOKEN", "private-test-token")
    requests = []

    def handler(request):
        requests.append(request)
        assert request.headers["Authorization"] == "Bearer private-test-token"
        if request.url.path == "/api/control/status":
            return httpx.Response(200, json={"runtime": {"training_phase": "training"}})
        if request.url.path == "/api/observability/export":
            return httpx.Response(200, content=b"PK\x03\x04binary-export")
        return httpx.Response(200, json={"started": True})

    config = Config(admin_token_env="TD_TEST_TOKEN")
    control = Control(config, Budget(30), transport=httpx.MockTransport(handler))
    try:
        assert control.status() == {"training_phase": "training"}
        control.start()
        body = json.loads(requests[-1].content)
        assert body["worker_count"] == 6
        assert body["client_limit"] == 5
        assert body["model_submission_deadline_ms"] == 45000
        assert control.request("GET", "/api/observability/export", raw=True) == b"PK\x03\x04binary-export"
    finally:
        control.close()


def test_control_errors_do_not_disclose_response_secrets():
    control = Control(
        Config(),
        Budget(30),
        transport=httpx.MockTransport(lambda _: httpx.Response(500, text="private-deployment-secret")),
    )
    try:
        with pytest.raises(RuntimeError) as failure:
            control.status()
        assert "HTTP 500" in str(failure.value)
        assert "private-deployment-secret" not in str(failure.value)
    finally:
        control.close()


def test_expired_budget_prevents_any_network_request():
    requests = []
    budget = Budget(30)
    budget.deadline = 0
    control = Control(
        Config(),
        budget,
        transport=httpx.MockTransport(
            lambda request: requests.append(request) or httpx.Response(200, json={})
        ),
    )
    try:
        with pytest.raises(ScenarioTimeout):
            control.status()
        assert requests == []
    finally:
        control.close()
