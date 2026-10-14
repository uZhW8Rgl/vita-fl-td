"""Read-only historical authority probes after a real aggregator reselection."""

from eth_abi import decode, encode
from eth_utils import keccak


def audit_former_aggregator(chain, identity, *, failed, replacement, block):
    registry, gm = identity["device_registry"], identity["gm_storage"]
    key = chain.call(registry, "actionKeys(address)", ["address"], [failed], ["address"], block)[0]
    resolved = chain.call(
        registry, "resolveAuthorizedParticipant(address)", ["address"], [key], ["address"], block
    )[0]
    current = chain.call(
        identity["aggregator_selection"], "getCurrentAggregator()", ["address"], block=block
    )[0]
    if (
        resolved.lower() != failed.lower()
        or current.lower() != replacement.lower()
        or failed.lower() == replacement.lower()
    ):
        raise ValueError("Historical former/current aggregator identities are not established")
    round_number = chain.call(gm, "getRound()", ["uint256"], block=block)[0]
    probes = [
        ("late_close", "closeModelSubmissions(uint256)", ["uint256"], [round_number]),
        (
            "late_finalization",
            "finalizeRoundWithAggregation(string,string,string,bytes32,bytes32,bytes)",
            ["string", "string", "string", "bytes32", "bytes32", "bytes"],
            [
                "test-model-cid",
                "test-signature-cid",
                "test-key-bundle-cid",
                bytes.fromhex("11" * 32),
                bytes.fromhex("22" * 32),
                b"",
            ],
        ),
    ]
    checks = []
    for name, signature, types, arguments in probes:
        chain.sequence += 1
        response = chain.http.post(
            "",
            json={
                "jsonrpc": "2.0",
                "id": chain.sequence,
                "method": "eth_call",
                "params": [
                    {
                        "to": gm,
                        "from": key,
                        "data": "0x" + (keccak(text=signature)[:4] + encode(types, arguments)).hex(),
                    },
                    block,
                ],
            },
            timeout=min(30, chain.budget.remaining()),
        )
        response.raise_for_status()
        body = response.json()
        data = (body.get("error") or {}).get("data")
        if body.get("id") != chain.sequence or not isinstance(data, str) or not data.startswith("0x08c379a0"):
            raise ValueError(
                "Former-aggregator call did not return an authenticated, classified contract rejection"
            )
        reason = decode(["string"], bytes.fromhex(data[10:]))[0]
        if reason != "Caller is not the current aggregator":
            raise ValueError("Former-aggregator call failed outside the required authority guard")
        checks.append({"name": name, "passed": True, "rejection_reason": reason})
    return {
        "status": "PASS",
        "scope": "historical-read-only-eth_call; no signed or mined late transaction",
        "block": block,
        "failed_aggregator": failed,
        "replacement": replacement,
        "former_action_key": key,
        "checks": checks,
    }
