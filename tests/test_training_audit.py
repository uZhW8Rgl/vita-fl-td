"""Real secp256k1 signatures and production Solidity encodings; no live chain."""

import copy

import pytest
from eth_abi import encode
from eth_keys import keys
from eth_keys.constants import SECPK1_N
from eth_utils import keccak

from vita_fl_td.training_audit import (
    AGGREGATION_TYPE,
    ROOT_SEED,
    SUBMISSION_TYPE,
    TrainingAuditError,
    audit_history,
    domain,
    output_hash,
    publication_hash,
    readable,
    typed_digest,
)

GM = "0x" + "ab" * 20
REG = "0x" + "cd" * 20


def signature(key, digest):
    value = key.sign_msg_hash(digest)
    return "0x" + (value.r.to_bytes(32, "big") + value.s.to_bytes(32, "big") + bytes([value.v + 27])).hex()


def valid_history():
    worker = keys.PrivateKey(b"w" * 32)
    publisher = keys.PrivateKey(b"p" * 32)
    w, a = worker.public_key.to_address(), publisher.public_key.to_address()
    d = domain(31337, GM)
    parent = keccak(b"initial accepted model tuple")
    model, package = keccak(b"local model"), keccak(b"encrypted local package")
    values = [1, a, w, parent, model, package, 0]
    types = ["uint256", "address", "address", "bytes32", "bytes32", "bytes32", "uint256"]
    commit = keccak(encode(types, values))
    root = keccak(encode(["bytes32", "address", "bytes32"], [ROOT_SEED, w, commit]))
    items = [
        {
            "worker": w,
            "aggregator": a,
            "round": 1,
            "parent_model_hash": readable(parent),
            "model_hash": readable(model),
            "package_hash": readable(package),
            "nonce": 0,
            "signature": signature(worker, typed_digest(d, SUBMISSION_TYPE, types, values)),
            "worker_action_key": w,
            "aggregator_action_key": a,
            "sender_action_key": a,
            "worker_authorized": True,
            "aggregator_authorized": True,
            "position": [10, 0, 0],
            "commitment": readable(commit),
            "extended_root": readable(root),
        }
    ]
    algorithm, pol = keccak(b"mean"), keccak(b"closed policy")
    cids = ["bafymodel", "bafysignature", "bafykeybundle"]
    artifacts = {
        "signature": b"outer RSA signature",
        "key-bundle": b"recipient wraps",
        "bundle": b"encrypted model",
    }
    output = output_hash(artifacts)
    pub = publication_hash(cids)
    plain = keccak(b"aggregate")
    args = [1, a, root, 1, algorithm, pol, plain, output, pub, 0]
    digest = typed_digest(
        d, AGGREGATION_TYPE, ["uint256", "address", "bytes32", "uint256", *(["bytes32"] * 5), "uint256"], args
    )
    evidence = {
        "aggregator": a,
        "action_key": a,
        "published": True,
        "input_count": 1,
        "input_root": readable(root),
        "algorithm": readable(algorithm),
        "policy_hash": readable(pol),
        "output_model_hash": readable(plain),
        "output_bundle_hash": readable(output),
        "publication_hash": readable(pub),
        "nonce": 0,
        "signature": signature(publisher, digest),
        "statement_digest": readable(digest),
    }
    history = {
        "schema_version": 1,
        "system": {"chain_id": 31337, "gm_storage": GM, "device_registry": REG},
        "anchor": {"hash": "0x" + "ef" * 32},
        "rounds": [
            {
                "round": 1,
                "parent_publication_hash": readable(parent),
                "accepted": items,
                "policy": {
                    "opened": True,
                    "closed": True,
                    "accepted": 1,
                    "input_root": readable(root),
                    "algorithm": readable(algorithm),
                    "policy_hash": readable(pol),
                },
                "aggregation": evidence,
                "completed": True,
                "aborted": False,
                "publisher_authorized": True,
                "sender_action_key": a,
                "cids": cids,
            }
        ],
    }
    policy = {
        "expected_system": history["system"],
        "anchor_hash": history["anchor"]["hash"],
        "expected_model": {"model_round": 2, "model": cids[0]},
    }
    return history, policy, {"1": artifacts}


def test_valid_public_audit_verifies_signatures_and_encrypted_bytes_without_plaintext():
    history, policy, artifacts = valid_history()
    report = audit_history(history, policy, artifacts=artifacts)
    assert report["status"] == "PASS"
    assert report["checks"][0]["encrypted_artifacts_verified"] is True
    assert "private_key" not in str(history)
    assert output_hash(artifacts["1"]) == output_hash(dict(reversed(list(artifacts["1"].items()))))


@pytest.mark.parametrize(
    "mutation,code",
    [
        ("model", "CONTRIBUTION_SIGNATURE_MISMATCH"),
        ("parent", "PARENT_MODEL_MISMATCH"),
        ("worker_key", "CONTRIBUTION_SIGNATURE_MISMATCH"),
        ("duplicate", "DUPLICATE_OR_AGGREGATOR_INPUT"),
        ("root", "INPUT_ROOT_MISMATCH"),
        ("count", "INPUT_COUNT_MISMATCH"),
        ("cid", "PUBLICATION_HASH_MISMATCH"),
        ("publisher_key", "UNAUTHORIZED_PUBLICATION"),
        ("policy", "AGGREGATION_POLICY_MISMATCH"),
        ("closed", "ROUND_NOT_FINALIZED"),
        ("unauthorized", "UNAUTHORIZED_CONTRIBUTION"),
        ("domain", "WRONG_HISTORY_DOMAIN"),
        ("anchor", "WRONG_HISTORY_ANCHOR"),
        ("artifact", "OUTPUT_BUNDLE_HASH_MISMATCH"),
        ("missing_artifact", "MISSING_ENCRYPTED_ARTIFACT"),
        ("final", "FINAL_MODEL_MISMATCH"),
        ("signature", "NON_CANONICAL_SIGNATURE"),
    ],
)
def test_specific_history_tampering_is_rejected(mutation, code):
    h, p, art = valid_history()
    r = h["rounds"][0]
    i = r["accepted"][0]
    if mutation == "model":
        i["model_hash"] = "0x" + "11" * 32
    elif mutation == "parent":
        i["parent_model_hash"] = "0x" + "22" * 32
    elif mutation == "worker_key":
        i["worker_action_key"] = "0x" + "33" * 20
    elif mutation == "duplicate":
        r["accepted"].append(copy.deepcopy(i))
    elif mutation == "root":
        r["policy"]["input_root"] = "0x" + "00" * 32
    elif mutation == "count":
        r["aggregation"]["input_count"] = 2
    elif mutation == "cid":
        r["cids"][0] = "another-model"
    elif mutation == "publisher_key":
        r["aggregation"]["action_key"] = "0x" + "44" * 20
    elif mutation == "policy":
        r["policy"]["algorithm"] = "0x" + "55" * 32
    elif mutation == "closed":
        r["policy"]["closed"] = False
    elif mutation == "unauthorized":
        i["worker_authorized"] = False
    elif mutation == "domain":
        p["expected_system"] = dict(p["expected_system"], chain_id=1)
    elif mutation == "anchor":
        p["anchor_hash"] = "0x" + "99" * 32
    elif mutation == "artifact":
        art["1"]["bundle"] = b"substitution"
    elif mutation == "missing_artifact":
        art = {}
    elif mutation == "final":
        p["expected_model"]["model_round"] = 3
    else:
        raw = bytes.fromhex(i["signature"][2:])
        s = SECPK1_N - int.from_bytes(raw[32:64], "big")
        i["signature"] = "0x" + (raw[:32] + s.to_bytes(32, "big") + raw[64:]).hex()
    with pytest.raises(TrainingAuditError, match=code):
        audit_history(h, p, artifacts=art)
