"""Audit real timeout votes and the atomic abort/reselection transaction."""

from __future__ import annotations

import re

from eth_abi import decode
from eth_utils import keccak


class QuorumEvidenceError(ValueError):
    pass


def need(value, message):
    if not value:
        raise QuorumEvidenceError(message)


def topic(signature):
    return "0x" + keccak(text=signature).hex()


def word_address(value):
    need(isinstance(value, str) and re.fullmatch(r"0x0{24}[0-9a-fA-F]{40}", value), "invalid indexed address")
    return "0x" + value[-40:].lower()


def position(event):
    try:
        return tuple(int(event[key], 16) for key in ("blockNumber", "transactionIndex", "logIndex"))
    except (KeyError, TypeError, ValueError):
        raise QuorumEvidenceError("missing event ordering fields") from None


def audit_timeout_quorum(chain, identity, events, *, round_number, failed_aggregator, roster, block):
    """Use contract snapshots, every distinct vote and emitted transition events.

    A block-state sample can establish an intermediate state only when that
    vote's block precedes the threshold block. Within one block, ordering is
    established by transaction/log order; no fabricated intermediate state.
    """
    address = identity["aggregator_selection"].lower()
    failed = failed_aggregator.lower()
    members = [member.lower() for member in roster]
    need(len(members) == len(set(members)) and failed in members, "invalid quorum roster")
    relevant = [e for e in events if str(e.get("address", "")).lower() == address and not e.get("removed")]
    report_topic = topic("AggregatorTimeoutReported(uint256,address,address,uint256,uint256)")
    abort_topic = topic("RoundAborted(uint256,address,address)")
    selection_topic = topic("AggregatorSelected(address,address,uint256,uint256)")
    reports, aborts, selections = [], [], []
    for event in relevant:
        topics = event.get("topics", [])
        if not topics or str(topics[0]).lower() not in {report_topic, abort_topic, selection_topic}:
            continue
        need(len(topics) == 4, "invalid timeout event topics")
        if topics[0].lower() == report_topic and int(topics[1], 16) == round_number:
            if word_address(topics[3]) != failed:
                continue
            try:
                count, required = decode(
                    ["uint256", "uint256"], bytes.fromhex(event["data"].removeprefix("0x"))
                )
            except (KeyError, ValueError, TypeError):
                raise QuorumEvidenceError("invalid timeout report data") from None
            reports.append((event, word_address(topics[2]), count, required))
        elif topics[0].lower() == abort_topic and int(topics[1], 16) == round_number:
            if word_address(topics[2]) == failed:
                aborts.append(event)
        elif topics[0].lower() == selection_topic and int(topics[3], 16) == round_number + 1:
            if word_address(topics[1]) == failed:
                selections.append(event)
    reports.sort(key=lambda item: position(item[0]))
    need(bool(reports), "no timeout votes")

    def call(name, types, args=(), input_types=(), at=block, target=address):
        return chain.call(target, name, types, args, input_types, at)[0]

    args, input_types = (round_number, failed), ("uint256", "address")
    eligible = call("timeoutEligibleReporterCount(uint256,address)", ["uint256"], args, input_types)
    required = call("timeoutRequiredReportCount(uint256,address)", ["uint256"], args, input_types)
    percentage = call("timeoutReportThresholdPercent()", ["uint256"])
    need(eligible == len(members) - 1 and 1 <= percentage <= 100, "unexpected eligible voters or threshold")
    computed = max(1, min(eligible, (eligible * percentage + 99) // 100))
    need(required == computed, "threshold does not match configured percentage")
    need(len(reports) == required, "incomplete or excessive timeout vote sequence")
    need([item[2] for item in reports] == list(range(1, required + 1)), "nonconsecutive timeout vote counts")
    need(all(item[3] == required for item in reports), "timeout threshold changed within vote sequence")
    reporters = [item[1] for item in reports]
    need(len(set(reporters)) == required, "duplicate timeout reporter")
    need(
        all(reporter in members and reporter != failed for reporter in reporters),
        "ineligible timeout reporter",
    )
    need(
        call("timeoutReportCount(uint256,address)", ["uint256"], args, input_types) == required,
        "stored report count differs from votes",
    )
    for reporter in reporters:
        voter_args = (*args, reporter)
        voter_types = (*input_types, "address")
        for name in ("timeoutReported", "timeoutReporterEligible"):
            need(
                call(f"{name}(uint256,address,address)", ["bool"], voter_args, voter_types) is True,
                "reporter is not confirmed in the contract snapshot",
            )

    need(len(aborts) == 1 and len(selections) == 1, "missing or duplicate abort/reselection event")
    threshold = reports[-1][0]
    abort, selection = aborts[0], selections[0]
    transaction_hash = threshold.get("transactionHash")
    need(
        isinstance(transaction_hash, str) and re.fullmatch(r"0x[0-9a-fA-F]{64}", transaction_hash),
        "missing threshold transaction",
    )
    need(
        abort.get("transactionHash") == selection.get("transactionHash") == transaction_hash,
        "abort and reselection must occur in the quorum transaction",
    )
    need(
        position(threshold)[:2] == position(abort)[:2] == position(selection)[:2],
        "abort and reselection are not in the same block and transaction",
    )
    need(position(threshold) < position(abort) < position(selection), "transition occurred before quorum")
    replacement = word_address(abort["topics"][3])
    need(
        replacement == word_address(selection["topics"][2])
        and replacement in members
        and replacement != failed,
        "invalid replacement aggregator",
    )
    need(
        call("roundAborted(uint256)", ["bool"], (round_number,), ("uint256",)) is True,
        "selection contract does not confirm aborted round",
    )
    need(
        call("roundAborted(uint256)", ["bool"], (round_number,), ("uint256",), target=identity["gm_storage"])
        is True,
        "GMStorage does not confirm aborted round",
    )
    need(
        call(
            "roundCompleted(uint256)", ["bool"], (round_number,), ("uint256",), target=identity["gm_storage"]
        )
        is False,
        "aborted round was counted as completed",
    )

    votes, samples, seen_transactions = [], [], set()
    threshold_block = position(threshold)[0]
    for event, reporter, count, _ in reports:
        number, tx_index, log_index = position(event)
        tx = event.get("transactionHash")
        need(isinstance(tx, str) and re.fullmatch(r"0x[0-9a-fA-F]{64}", tx), "invalid vote transaction")
        need(tx not in seen_transactions, "multiple reports attributed to one transaction")
        seen_transactions.add(tx)
        timestamp = int(chain.rpc("eth_getBlockByNumber", [event["blockNumber"], False])["timestamp"], 16)
        votes.append(
            {
                "reporter": reporter,
                "report_count": count,
                "required_reports": required,
                "block_number": number,
                "transaction_hash": tx,
                "transaction_index": tx_index,
                "log_index": log_index,
                "block_timestamp_unix_seconds": timestamp,
                "quorum_reached": count == required,
            }
        )
        if count < required and number < threshold_block:
            at = event["blockNumber"]
            current = call("getCurrentAggregator()", ["address"], at=at).lower()
            aborted = call(
                "roundAborted(uint256)",
                ["bool"],
                (round_number,),
                ("uint256",),
                at=at,
                target=identity["gm_storage"],
            )
            completed = call(
                "roundCompleted(uint256)",
                ["bool"],
                (round_number,),
                ("uint256",),
                at=at,
                target=identity["gm_storage"],
            )
            need(
                current == failed and aborted is False and completed is False,
                "aggregator changed or round terminated below quorum",
            )
            samples.append(
                {"block_number": number, "aggregator": current, "aborted": aborted, "completed": completed}
            )
    last = votes[-1]
    return {
        "round": round_number,
        "failed_aggregator": failed,
        "new_aggregator": replacement,
        "report_count": required,
        "required_reports": required,
        "eligible_reporters": eligible,
        "threshold_percent": percentage,
        "votes": votes,
        "below_quorum_preserved": True,
        "below_quorum_state_samples": samples,
        "below_quorum_evidence_basis": "ordered-contract-events-and-available-historical-block-states",
        "block_number": last["block_number"],
        "transaction_hash": transaction_hash,
        "block_timestamp_unix_seconds": last["block_timestamp_unix_seconds"],
        "abort_transaction_hash": abort["transactionHash"],
        "reselection_transaction_hash": selection["transactionHash"],
        "timing_basis": "chain-block-timestamp",
    }
