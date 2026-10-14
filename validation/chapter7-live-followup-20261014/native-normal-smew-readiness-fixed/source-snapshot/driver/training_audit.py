"""Public historical contribution/publication verification, without model keys.

The configured RPC/history anchor is trusted for historical authorization and
accepted state. EIP-712 signatures and ordered commitments are recomputed here;
no plaintext model or tensor arithmetic is used.
"""

from __future__ import annotations

import hashlib
import re

from eth_abi import decode, encode
from eth_keys import keys
from eth_keys.constants import SECPK1_N
from eth_utils import keccak

from .clients import readable

SUBMISSION_TYPE = "ModelSubmission(uint256 round,address aggregator,address worker,bytes32 parentModelHash,bytes32 modelHash,bytes32 packageHash,uint256 nonce)"
AGGREGATION_TYPE = "AggregationStatement(uint256 round,address aggregator,bytes32 inputRoot,uint256 inputCount,bytes32 algorithmHash,bytes32 policyHash,bytes32 outputModelHash,bytes32 outputBundleHash,bytes32 publicationHash,uint256 nonce)"
SUBMIT_CALL = "recordModelSubmission(uint256,address,bytes32,bytes32,bytes32,uint256,bytes)"
FINALIZE_CALL = "finalizeRoundWithAggregation(string,string,string,bytes32,bytes32,bytes)"
SUBMISSION_EVENT = "ModelSubmissionRecorded(uint256,address,address,bytes32,bytes32,bytes32,uint256)"
PUBLICATION_EVENT = (
    "GlobalModelPublished(uint256,address,string,string,string,bytes32,bytes32,bytes32,bytes32)"
)
ROOT_SEED = keccak(text="VITA-FL:aggregation-input-root:v1")
LIMIT = 10000


class TrainingAuditError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def need(ok, code):
    if not ok:
        raise TrainingAuditError(code)


def raw(value, size=None):
    need(isinstance(value, str) and re.fullmatch(r"0x(?:[a-fA-F0-9]{2})*", value), "INVALID_HEX")
    result = bytes.fromhex(value[2:])
    need(size is None or len(result) == size, "INVALID_HEX_LENGTH")
    return result


def address(value):
    raw(value, 20)
    return value.lower()


def integer(value):
    need(type(value) is int and 0 <= value < 2**256, "INVALID_INTEGER")
    return value


def domain(chain_id, gm):
    return keccak(
        encode(
            ["bytes32", "bytes32", "bytes32", "uint256", "address"],
            [
                keccak(
                    text="EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
                ),
                keccak(text="VITA-FL GMStorage"),
                keccak(text="1"),
                integer(chain_id),
                address(gm),
            ],
        )
    )


def typed_digest(domain_hash, statement_type, types, values):
    return keccak(
        b"\x19\x01"
        + domain_hash
        + keccak(encode(["bytes32", *types], [keccak(text=statement_type), *values]))
    )


def recover(digest, signature):
    sig = raw(signature, 65)
    r, s, v = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big"), sig[64]
    # Match StrictECDSA: canonical low-s signatures and Solidity v=27/28.
    need(v in (27, 28) and 0 < r < SECPK1_N and 0 < s <= SECPK1_N // 2, "NON_CANONICAL_SIGNATURE")
    try:
        return keys.Signature(vrs=(v - 27, r, s)).recover_public_key_from_msg_hash(digest).to_address()
    except Exception:
        raise TrainingAuditError("INVALID_SIGNATURE") from None


def publication_hash(cids):
    need(
        isinstance(cids, list)
        and len(cids) == 3
        and all(isinstance(x, str) and 0 < len(x) <= 256 for x in cids),
        "INVALID_PUBLICATION_CIDS",
    )
    return keccak(encode(["string"] * 3, cids))


def output_hash(artifacts):
    need(set(artifacts) == {"bundle", "signature", "key-bundle"}, "MISSING_ENCRYPTED_ARTIFACT")
    h = hashlib.sha256()
    fields = {
        "domain": b"VITA-FL:global-model-output-bundle:v2",
        **{k: artifacts[k] for k in ("bundle", "signature", "key-bundle")},
    }
    for label, value in fields.items():
        need(isinstance(value, bytes), "INVALID_ARTIFACT_BYTES")
        tag = label.encode()
        h.update(len(tag).to_bytes(8, "big") + tag + len(value).to_bytes(8, "big") + value)
    return h.digest()


def audit_history(history, policy, *, artifacts=None):
    need(isinstance(history, dict) and history.get("schema_version") == 1, "INVALID_HISTORY_SCHEMA")
    expected = policy["expected_system"]
    system = history["system"]
    need(
        integer(system["chain_id"]) == integer(expected["chain_id"])
        and address(system["gm_storage"]) == address(expected["gm_storage"])
        and address(system["device_registry"]) == address(expected["device_registry"]),
        "WRONG_HISTORY_DOMAIN",
    )
    # This anchor must be supplied locally, not copied out of the submitted history.
    need(raw(history["anchor"]["hash"], 32) == raw(policy["anchor_hash"], 32), "WRONG_HISTORY_ANCHOR")
    d = domain(system["chain_id"], system["gm_storage"])
    rounds = history["rounds"]
    need(isinstance(rounds, list) and 0 < len(rounds) <= LIMIT, "INVALID_ROUND_HISTORY")
    checks, previous_round, previous_publication = [], -1, None
    seen_worker_nonces, seen_publisher_nonces = set(), set()
    for entry in rounds:
        n = integer(entry["round"])
        need(n > previous_round, "ROUND_ORDER_MISMATCH")
        parent = raw(entry["parent_publication_hash"], 32)
        if previous_publication is not None:
            need(parent == previous_publication, "PARENT_PUBLICATION_MISMATCH")
        accepted, evidence, pol = entry["accepted"], entry["aggregation"], entry["policy"]
        need(
            pol["opened"] is True and pol["closed"] is True and evidence["published"] is True,
            "ROUND_NOT_FINALIZED",
        )
        need(entry["completed"] is True and entry["aborted"] is False, "ROUND_NOT_ACCEPTED")
        need(
            isinstance(accepted, list) and len(accepted) <= LIMIT and (n == 0 or len(accepted) > 0),
            "EMPTY_LEARNED_ROUND",
        )
        root, seen_workers, previous_position = ROOT_SEED, set(), None
        aggregator = address(evidence["aggregator"])
        for item in accepted:
            worker = address(item["worker"])
            need(worker not in seen_workers and worker != aggregator, "DUPLICATE_OR_AGGREGATOR_INPUT")
            seen_workers.add(worker)
            position = tuple(integer(v) for v in item["position"])
            need(
                len(position) == 3 and (previous_position is None or position > previous_position),
                "INPUT_ORDER_MISMATCH",
            )
            previous_position = position
            need(
                address(item["aggregator"]) == aggregator and integer(item["round"]) == n,
                "INPUT_CONTEXT_MISMATCH",
            )
            need(
                item["worker_authorized"] is True and item["aggregator_authorized"] is True,
                "UNAUTHORIZED_CONTRIBUTION",
            )
            need(
                address(item["sender_action_key"]) == address(item["aggregator_action_key"]),
                "WRONG_ACCEPTANCE_AUTHORITY",
            )
            need(raw(item["parent_model_hash"], 32) == parent, "PARENT_MODEL_MISMATCH")
            nonce = integer(item["nonce"])
            identity = (worker, nonce)
            need(identity not in seen_worker_nonces, "CONTRIBUTION_NONCE_REUSED")
            seen_worker_nonces.add(identity)
            model, package = raw(item["model_hash"], 32), raw(item["package_hash"], 32)
            need(any(model) and any(package), "ZERO_CONTRIBUTION_HASH")
            values = [n, aggregator, worker, parent, model, package, nonce]
            types = ["uint256", "address", "address", "bytes32", "bytes32", "bytes32", "uint256"]
            digest = typed_digest(d, SUBMISSION_TYPE, types, values)
            need(
                recover(digest, item["signature"]) == address(item["worker_action_key"]),
                "CONTRIBUTION_SIGNATURE_MISMATCH",
            )
            commitment = keccak(encode(types, values))
            root = keccak(encode(["bytes32", "address", "bytes32"], [root, worker, commitment]))
            need(
                raw(item["commitment"], 32) == commitment and raw(item["extended_root"], 32) == root,
                "ACCEPTED_COMMITMENT_MISMATCH",
            )
        count = len(accepted)
        need(integer(pol["accepted"]) == integer(evidence["input_count"]) == count, "INPUT_COUNT_MISMATCH")
        need(raw(pol["input_root"], 32) == raw(evidence["input_root"], 32) == root, "INPUT_ROOT_MISMATCH")
        need(
            raw(pol["algorithm"], 32) == raw(evidence["algorithm"], 32)
            and raw(pol["policy_hash"], 32) == raw(evidence["policy_hash"], 32),
            "AGGREGATION_POLICY_MISMATCH",
        )
        pubhash = publication_hash(entry["cids"])
        need(pubhash == raw(evidence["publication_hash"], 32), "PUBLICATION_HASH_MISMATCH")
        pubnonce = integer(evidence["nonce"])
        need((aggregator, pubnonce) not in seen_publisher_nonces, "PUBLICATION_NONCE_REUSED")
        seen_publisher_nonces.add((aggregator, pubnonce))
        need(
            entry["publisher_authorized"] is True
            and address(entry["sender_action_key"]) == address(evidence["action_key"]),
            "UNAUTHORIZED_PUBLICATION",
        )
        values = [
            n,
            aggregator,
            root,
            count,
            raw(evidence["algorithm"], 32),
            raw(evidence["policy_hash"], 32),
            raw(evidence["output_model_hash"], 32),
            raw(evidence["output_bundle_hash"], 32),
            pubhash,
            pubnonce,
        ]
        digest = typed_digest(
            d,
            AGGREGATION_TYPE,
            ["uint256", "address", "bytes32", "uint256", *(["bytes32"] * 5), "uint256"],
            values,
        )
        need(any(values[6]) and any(values[7]), "ZERO_OUTPUT_HASH")
        need(
            digest == raw(evidence["statement_digest"], 32)
            and recover(digest, evidence["signature"]) == address(evidence["action_key"]),
            "PUBLICATION_SIGNATURE_MISMATCH",
        )
        artifacts_verified = False
        if artifacts is not None:
            need(str(n) in artifacts, "MISSING_ENCRYPTED_ARTIFACT")
            need(output_hash(artifacts[str(n)]) == values[7], "OUTPUT_BUNDLE_HASH_MISMATCH")
            artifacts_verified = True
        checks.append(
            {
                "round": n,
                "input_count": count,
                "input_root": readable(root),
                "publication_hash": readable(pubhash),
                "signatures_verified": True,
                "encrypted_artifacts_verified": artifacts_verified,
            }
        )
        previous_round, previous_publication = n, pubhash
    final = policy["expected_model"]
    need(
        final["model_round"] == previous_round + 1 and final["model"] == rounds[-1]["cids"][0],
        "FINAL_MODEL_MISMATCH",
    )
    return {
        "schema_version": 1,
        "status": "PASS",
        "ok": True,
        "checks": checks,
        "boundary": "public-signature-and-commitment-audit-on-locally-anchored-RPC-history",
        "limitations": [
            "Historical authority and accepted state depend on the configured RPC/history anchor.",
            "No independent tensor arithmetic, plaintext hash recomputation, or data-quality assessment.",
        ],
    }


def _tx(chain, event, selector, types):
    tx = chain.rpc("eth_getTransactionByHash", [event["transactionHash"]])
    need(tx is not None and tx["to"].lower() == chain.gm.lower(), "TRANSACTION_CONTEXT_MISMATCH")
    data = raw(tx["input"])
    need(data[:4] == keccak(text=selector)[:4], "TRANSACTION_SELECTOR_MISMATCH")
    values = decode(types, data[4:])
    need(encode(types, values) == data[4:], "NON_CANONICAL_CALLDATA")
    return tx, values


def export_history(chain, *, first_block="0x0"):
    system = chain.connect()
    anchor = chain.rpc("eth_getBlockByNumber", [chain.rpc("eth_blockNumber", []), False])
    events = chain.logs(first_block, anchor["number"])
    need(len(events) <= 100000, "HISTORY_LIMIT_EXCEEDED")
    events.sort(key=lambda e: tuple(int(e[k], 16) for k in ("blockNumber", "transactionIndex", "logIndex")))
    submissions, publications, extensions = {}, {}, {}
    extension_topic = (
        "0x" + keccak(text="RoundAggregationInputExtended(uint256,address,uint32,bytes32,bytes32)").hex()
    )
    for e in events:
        topic = e["topics"][0]
        if (
            topic not in ["0x" + keccak(text=t).hex() for t in [SUBMISSION_EVENT, PUBLICATION_EVENT]]
            and topic != extension_topic
        ):
            continue
        n = int(e["topics"][1], 16)
        if topic == extension_topic:
            worker = "0x" + e["topics"][2][-40:]
            extensions[(n, worker)] = decode(["uint32", "bytes32", "bytes32"], raw(e["data"]))
        elif topic == "0x" + keccak(text=SUBMISSION_EVENT).hex():
            tx, values = _tx(
                chain,
                e,
                SUBMIT_CALL,
                ["uint256", "address", "bytes32", "bytes32", "bytes32", "uint256", "bytes"],
            )
            worker, aggregator = values[1].lower(), "0x" + e["topics"][2][-40:]
            need(n == values[0] and worker == "0x" + e["topics"][3][-40:], "SUBMISSION_EVENT_MISMATCH")
            need(
                decode(["bytes32", "bytes32", "bytes32", "uint256"], raw(e["data"])) == values[2:6],
                "SUBMISSION_EVENT_MISMATCH",
            )
            block = e["blockNumber"]
            registry = system["device_registry"]
            key = chain.call(registry, "actionKeys(address)", ["address"], [worker], ["address"], block)[0]
            agkey = chain.call(
                registry, "actionKeys(address)", ["address"], [aggregator], ["address"], block
            )[0]
            submissions.setdefault(n, []).append(
                {
                    "round": n,
                    "worker": worker,
                    "aggregator": aggregator,
                    "model_hash": readable(values[2]),
                    "package_hash": readable(values[3]),
                    "parent_model_hash": readable(values[4]),
                    "nonce": values[5],
                    "signature": readable(values[6]),
                    "worker_action_key": key,
                    "aggregator_action_key": agkey,
                    "sender_action_key": tx["from"],
                    "worker_authorized": chain.call(
                        registry, "isAuthorized(address)", ["bool"], [worker], ["address"], block
                    )[0],
                    "aggregator_authorized": chain.call(
                        registry, "isAuthorized(address)", ["bool"], [aggregator], ["address"], block
                    )[0],
                    "position": [int(e[k], 16) for k in ["blockNumber", "transactionIndex", "logIndex"]],
                    "transaction_hash": e["transactionHash"],
                }
            )
        else:
            tx, values = _tx(
                chain, e, FINALIZE_CALL, ["string", "string", "string", "bytes32", "bytes32", "bytes"]
            )
            pub = decode(
                ["string", "string", "string", "bytes32", "bytes32", "bytes32", "bytes32"], raw(e["data"])
            )
            need(tuple(values[:5]) == pub[:5], "PUBLICATION_EVENT_MISMATCH")
            publications[n] = (e, tx, values)
    rounds = []
    for n, (event, tx, values) in sorted(publications.items()):
        block = event["blockNumber"]
        policy, aggregation = chain.policy(n, block), chain.evidence(n, block)
        accepted = submissions.get(n, [])
        for item in accepted:
            need((n, item["worker"]) in extensions, "INPUT_EXTENSION_MISSING")
            _, commitment, root = extensions[(n, item["worker"])]
            item.update(commitment=readable(commitment), extended_root=readable(root))
        # Pin the accepted parent at the block before round opening. If multiple
        # transitions occur in one block, callers must export transaction-state
        # evidence rather than silently assuming a pre-state.
        if accepted:
            parent = accepted[0]["parent_model_hash"]
        else:
            parent = readable(publication_hash(list(values[:3])))
        rounds.append(
            {
                "round": n,
                "accepted": accepted,
                "parent_publication_hash": parent,
                "policy": policy,
                "aggregation": aggregation,
                "cids": list(values[:3]),
                "sender_action_key": tx["from"],
                "publisher_authorized": chain.call(
                    system["device_registry"],
                    "isAuthorized(address)",
                    ["bool"],
                    [aggregation["aggregator"]],
                    ["address"],
                    block,
                )[0],
                "completed": chain.round_flag("roundCompleted", n, block),
                "aborted": chain.round_flag("roundAborted", n, block),
            }
        )
    return {
        "schema_version": 1,
        "system": system,
        "anchor": {"hash": anchor["hash"], "number": anchor["number"]},
        "rounds": rounds,
    }
