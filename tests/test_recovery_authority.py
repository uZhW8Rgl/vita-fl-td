from types import SimpleNamespace
import httpx
import pytest
from eth_abi import encode
from vita_fl_td.recovery_authority import audit_former_aggregator


@pytest.mark.parametrize(
    "reason", ["Caller is not the current aggregator", "Model submissions are still open", None]
)
def test_former_authority_requires_the_specific_guard_at_the_reselection_block(reason):
    failed, replacement, key = ["0x" + value * 40 for value in ["1", "2", "3"]]
    block = "0x17"
    requests = []

    def handle(request):
        import json

        body = json.loads(request.content)
        requests.append(body)
        assert body["params"][1] == block and body["params"][0]["from"] == key
        value = {"jsonrpc": "2.0", "id": body["id"]}
        if reason is None:
            value["result"] = "0x"
        else:
            value["error"] = {"code": 3, "data": "0x08c379a0" + encode(["string"], [reason]).hex()}
        return httpx.Response(200, json=value)

    def call(address, signature, *args, **kwargs):
        assert kwargs.get("block", args[-1] if args else None) == block
        return [
            {
                "actionKeys(address)": key,
                "resolveAuthorizedParticipant(address)": failed,
                "getCurrentAggregator()": replacement,
                "getRound()": 2,
            }[signature]
        ]

    chain = SimpleNamespace(
        call=call,
        sequence=0,
        budget=SimpleNamespace(remaining=lambda: 30),
        http=httpx.Client(base_url="https://test.example", transport=httpx.MockTransport(handle)),
    )
    identity = {"device_registry": "registry", "gm_storage": "gm", "aggregator_selection": "selection"}
    if reason == "Caller is not the current aggregator":
        report = audit_former_aggregator(chain, identity, failed=failed, replacement=replacement, block=block)
        assert report["status"] == "PASS" and len(report["checks"]) == 2 and len(requests) == 2
    else:
        with pytest.raises(ValueError):
            audit_former_aggregator(chain, identity, failed=failed, replacement=replacement, block=block)
