"""Real mined score transitions plus read-only attacks at original chain blocks.

No account impersonation RPC, snapshots, time changes, writes, signing keys or
private TEE access are used. eth_call's from field simulates contract authority;
it does not demonstrate possession of the stated sender's action key.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from eth_abi import decode, encode
from eth_utils import keccak

from .clients import Budget, Chain
from .training_audit import PUBLICATION_EVENT, SUBMISSION_EVENT, SUBMIT_CALL

CREDIT = "ContributionIncremented(uint256,address,uint256)"
PENALTY = "ContributionDecremented(uint256,address,uint256,string)"
VOTE = "AggregatorTimeoutReported(uint256,address,address,uint256,uint256)"
CLOSED = "ModelSubmissionsClosed(uint256,address,uint256)"
SUBMIT_TYPES = ["uint256", "address", "bytes32", "bytes32", "bytes32", "uint256", "bytes"]
FINALIZE_TYPES = ["string", "string", "string", "bytes32", "bytes32", "bytes"]
PENALTY_CALL = "penalizeContribution(uint256,address,address[],string)"
PENALTY_TYPES = ["uint256", "address", "address[]", "string"]


def topic(signature):
    return "0x" + keccak(text=signature).hex()


def calldata(signature, types, values):
    return "0x" + (keccak(text=signature)[:4] + encode(types, values)).hex()


def read_call(chain, to, sender, data, block):
    """Return a stable EVM reason, never accept a connection/RPC error as revert."""
    chain.sequence += 1
    response = chain.http.post(
        "",
        json={
            "jsonrpc": "2.0",
            "id": chain.sequence,
            "method": "eth_call",
            "params": [{"to": to, "from": sender, "data": data}, block],
        },
        timeout=min(30, chain.budget.remaining()),
    )
    response.raise_for_status()
    body = response.json()
    if body.get("id") != chain.sequence:
        raise ValueError("RPC response id mismatch")
    if "error" not in body:
        if body.get("result") != "0x":
            raise ValueError("expected void Solidity call")
        return None
    data = body["error"].get("data")
    if not isinstance(data, str) or not data.startswith("0x08c379a0"):
        raise ValueError("classified Solidity Error(string) revert required")
    return decode(["string"], bytes.fromhex(data[10:]))[0]


def execute_score_history(result, config):
    policy = json.loads(Path(config.target["policy_file"]).read_text())
    anchor = policy["anchor"]
    chain = Chain(
        SimpleNamespace(
            rpc_url=policy["rpc_url"], gm_storage_address=policy["expected_system"]["gm_storage"]
        ),
        Budget(config.timeout_seconds),
    )
    try:
        identity = chain.connect()
        result.check(
            "pinned_chain_identity",
            {k: v.lower() if isinstance(v, str) else v for k, v in identity.items()},
            {k: v.lower() if isinstance(v, str) else v for k, v in policy["expected_system"].items()},
        )
        block = chain.rpc("eth_getBlockByNumber", [anchor["number"], False])
        result.check("original_history_still_available", block["hash"], anchor["hash"])
        gm, registry, selection = (
            identity["gm_storage"],
            identity["device_registry"],
            identity["aggregator_selection"],
        )
        result.check(
            "completed_recovery_model_round",
            chain.call(gm, "getRound()", ["uint256"], block=anchor["number"])[0],
            policy["expected_final_model_round"],
        )
        events = chain.rpc(
            "eth_getLogs", [{"address": [gm, selection], "fromBlock": "0x0", "toBlock": anchor["number"]}]
        )
        events.sort(
            key=lambda e: tuple(int(e[k], 16) for k in ("blockNumber", "transactionIndex", "logIndex"))
        )
        if len(events) > 10000:
            raise ValueError("event budget exceeded")
        result.write("original-events.json", events)
        transactions = {}
        receipts = {}

        def transaction(event):
            tx_hash = event["transactionHash"]
            if tx_hash not in transactions:
                transactions[tx_hash] = chain.rpc("eth_getTransactionByHash", [tx_hash])
                receipts[tx_hash] = chain.rpc("eth_getTransactionReceipt", [tx_hash])
            receipt = receipts[tx_hash]
            result.check("mined:" + tx_hash, receipt["status"], "0x1")
            result.check("receipt_block:" + tx_hash, receipt["blockHash"], event["blockHash"])
            result.check(
                "receipt_contains_event:" + tx_hash + ":" + event["logIndex"], event in receipt["logs"]
            )
            return transactions[tx_hash]

        credits = [e for e in events if e["topics"][0] == topic(CREDIT)]
        penalties = [e for e in events if e["topics"][0] == topic(PENALTY)]
        inputs = [e for e in events if e["topics"][0] == topic(SUBMISSION_EVENT)]
        pubs = [e for e in events if e["topics"][0] == topic(PUBLICATION_EVENT)]
        votes = [e for e in events if e["topics"][0] == topic(VOTE)]
        closed = [e for e in events if e["topics"][0] == topic(CLOSED)]
        result.check("genuine_contributions_present", bool(inputs))
        result.check("genuine_publications_present", bool(pubs))
        result.check("timeout_penalty_present", len(penalties), 1)
        result.check("three_real_timeout_votes", len(votes), 3)
        # Reconstruct all scores from zero and reconcile event values with
        # contract storage at each block. Check independent causes/authority.
        scores, causes, transition_rows = {}, set(), []
        for event in [e for e in events if e["topics"][0] in {topic(CREDIT), topic(PENALTY)}]:
            n, participant = int(event["topics"][1], 16), "0x" + event["topics"][2][-40:]
            tx = transaction(event)
            is_credit = event["topics"][0] == topic(CREDIT)
            encoded = bytes.fromhex(event["data"][2:])
            after, reason = (
                (*decode(["uint256"], encoded), None) if is_credit else decode(["uint256", "string"], encoded)
            )
            before = scores.get(participant, 0)
            expected = before + 1 if is_credit else max(0, before - 1)
            result.check(f"score:{n}:{participant}:delta", after, expected)
            score = chain.call(
                gm, "getContribution(address)", ["uint256"], [participant], ["address"], event["blockNumber"]
            )[0]
            # A block with two changes for the same identity would require an
            # end-of-block grouped comparison rather than a per-event oracle.
            same_block = [
                e
                for e in credits + penalties
                if e["blockNumber"] == event["blockNumber"] and e["topics"][2] == event["topics"][2]
            ]
            if len(same_block) != 1:
                raise ValueError("ambiguous per-event block-state attribution")
            result.check(f"score:{n}:{participant}:storage", score, after)
            before_storage = chain.call(
                gm,
                "getContribution(address)",
                ["uint256"],
                [participant],
                ["address"],
                hex(int(event["blockNumber"], 16) - 1),
            )[0]
            result.check(f"score:{n}:{participant}:before", before_storage, before)
            if is_credit:
                matched = [
                    e
                    for e in inputs + pubs
                    if e["transactionHash"] == event["transactionHash"]
                    and e["topics"][1] == event["topics"][1]
                    and (
                        "0x"
                        + (e["topics"][3] if e["topics"][0] == topic(SUBMISSION_EVENT) else e["topics"][2])[
                            -40:
                        ]
                    )
                    == participant
                ]
                result.check(f"score:{n}:{participant}:one_cause", len(matched), 1)
                kind = "contribution" if matched[0]["topics"][0] == topic(SUBMISSION_EVENT) else "aggregation"
                key = (kind, n, participant)
                result.check(f"score:{n}:{participant}:no_duplicate_credit", key not in causes)
                causes.add(key)
                agg = "0x" + matched[0]["topics"][2][-40:]
                action = chain.call(
                    registry, "actionKeys(address)", ["address"], [agg], ["address"], event["blockNumber"]
                )[0]
                result.check(f"score:{n}:{participant}:authorised_sender", tx["from"].lower(), action.lower())
            else:
                kind = "timeout_penalty"
                result.check("legitimate_timeout_reason", reason, "aggregator_timeout_consensus")
                result.check("penalty_caller_contract", tx["to"].lower(), selection.lower())
                result.check(
                    "penalty_on_quorum_transaction", event["transactionHash"], votes[-1]["transactionHash"]
                )
            scores[participant] = after
            transition_rows.append(
                {
                    "case": kind,
                    "round": n,
                    "participant": participant,
                    "score_before": before,
                    "score_after": after,
                    "transaction_hash": event["transactionHash"],
                    "block": event["blockNumber"],
                    "boundary": "genuine-mined-original-TEE-workflow-transaction",
                }
            )
        result.check("credit_causes_reconciled", len(credits), len(inputs) + len(pubs))
        probes = []

        def probe(name, to, sender, data, at, expected):
            observed = read_call(chain, to, sender, data, at)
            row = {
                "case": name,
                "to": to,
                "from": sender,
                "data": data,
                "block": at,
                "expected_revert": expected,
                "observed_revert": observed,
                "boundary": "read-only-historical-eth_call; sender-key-possession-not-demonstrated",
            }
            probes.append(row)
            result.observe("score_guard", row)
            result.check(name, observed, expected)

        # Positive real acceptance then identical/conflicting retry at its
        # mined post-state while the same round and aggregator are still active.
        chosen = next(e for e in inputs if int(e["topics"][1], 16) > 1)
        tx = transaction(chosen)
        original = bytes.fromhex(tx["input"][2:])
        result.check("submission_selector", original[:4].hex(), keccak(text=SUBMIT_CALL)[:4].hex())
        args = list(decode(SUBMIT_TYPES, original[4:]))
        probe("identical_retry", gm, tx["from"], tx["input"], chosen["blockNumber"], None)
        conflicting = list(args)
        conflicting[2] = bytes([conflicting[2][0] ^ 1]) + conflicting[2][1:]
        probe(
            "conflicting_retry",
            gm,
            tx["from"],
            calldata(SUBMIT_CALL, SUBMIT_TYPES, conflicting),
            chosen["blockNumber"],
            "Conflicting model submission hash",
        )
        n, participant = args[:2]
        agg = "0x" + chosen["topics"][2][-40:]
        closure = next(e for e in closed if int(e["topics"][1], 16) == n)
        publication = next(e for e in pubs if int(e["topics"][1], 16) == n)
        result.check(
            "closed_unpublished_state_available",
            int(closure["blockNumber"], 16) < int(publication["blockNumber"], 16),
        )
        penalty_data = calldata(PENALTY_CALL, PENALTY_TYPES, [n, agg, [participant], "missed_model_deadline"])
        probe(
            "accepted_worker_penalty",
            gm,
            tx["from"],
            penalty_data,
            closure["blockNumber"],
            "Cannot penalize submitted model",
        )
        attacker = "0x" + "ab" * 20
        probe(
            "unauthorized_penalty",
            gm,
            attacker,
            penalty_data,
            closure["blockNumber"],
            "action key not registered",
        )
        first_vote = votes[0]
        vote_tx = transaction(first_vote)
        vote_args = list(decode(["uint256", "address"], bytes.fromhex(vote_tx["input"][10:])))
        probe(
            "duplicate_vote",
            selection,
            vote_tx["from"],
            vote_tx["input"],
            first_vote["blockNumber"],
            "timeout already reported",
        )
        probe(
            "ineligible_vote",
            selection,
            attacker,
            vote_tx["input"],
            first_vote["blockNumber"],
            "action key not registered",
        )
        # Use a real accepted-input block during the actual round-one window.
        early = next(e for e in inputs if int(e["topics"][1], 16) == vote_args[0])
        early_block = chain.rpc("eth_getBlockByNumber", [early["blockNumber"], False])
        early_policy = chain.policy(vote_args[0], early["blockNumber"])
        result.check(
            "early_vote_window_really_active",
            early_policy["opened"]
            and not early_policy["closed"]
            and int(early_block["timestamp"], 16) <= early_policy["deadline"],
        )
        probe(
            "early_timeout_vote",
            selection,
            vote_tx["from"],
            vote_tx["input"],
            early["blockNumber"],
            "submission window is still active",
        )
        failed = "0x" + votes[-1]["topics"][3][-40:]
        former_key = chain.call(
            registry, "actionKeys(address)", ["address"], [failed], ["address"], votes[-1]["blockNumber"]
        )[0]
        pubtx = transaction(publication)
        probe(
            "former_aggregator_publish",
            gm,
            former_key,
            pubtx["input"],
            votes[-1]["blockNumber"],
            "Caller is not the current aggregator",
        )
        result.write("transactions.json", transactions)
        result.write("transaction-receipts.json", receipts)
        result.write(
            "score-transition-matrix.json",
            {"transitions": transition_rows, "guard_probes": probes, "final_scores": scores},
        )
        result.data.update(
            {
                "boundary": "live-RPC-original-mined-score-transitions-and-historical-read-only-guards",
                "mined_score_credits": len(credits),
                "mined_score_penalties": len(penalties),
                "historical_guard_cases": len(probes),
                "limitations": [
                    "The configured Anvil RPC, original block hash and contract state are trusted; this is not consensus or light-client validation.",
                    "Eight retry/negative cases are historical eth_call simulations, not newly signed/mined TEE actions.",
                    "The one actual timeout penalty exercises the zero floor; a positive-score decrement and repeated applied penalty need another controlled condition.",
                    "Publications and submissions are real recorded workload transactions; numerical model quality is outside the score oracle.",
                ],
            }
        )
        result.check(
            "original_anchor_unchanged",
            chain.rpc("eth_getBlockByNumber", [anchor["number"], False])["hash"],
            anchor["hash"],
        )
    finally:
        chain.close()
