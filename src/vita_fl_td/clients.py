"""Real Control API and read-only Ethereum JSON-RPC adapters."""

from __future__ import annotations

import os
import time
from dataclasses import asdict

from eth_abi import decode, encode
from eth_utils import keccak

from .results import ScenarioTimeout
from .tls import verified_client


class Budget:
    def __init__(self, seconds: float):
        self.deadline = time.monotonic() + seconds

    def remaining(self) -> float:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise ScenarioTimeout("scenario deadline exceeded")
        return remaining

    def sleep(self, seconds: float) -> None:
        time.sleep(min(seconds, self.remaining()))
        self.remaining()


class Control:
    def __init__(self, config, budget, *, transport=None):
        self.config, self.budget = config, budget
        token = os.environ.get(config.admin_token_env, "")
        self.http = verified_client(
            base_url=config.control_url,
            transport=transport,
            headers={"Authorization": f"Bearer {token}"} if token else {},
        )

    def request(self, method, path, payload=None, *, expected=200, raw=False):
        response = self.http.request(
            method, path, json=payload, timeout=min(self.budget.remaining(), 600 if method == "POST" else 30)
        )
        if response.status_code != expected:
            # Do not log arbitrary response bodies that may include deployment secrets.
            raise RuntimeError(
                f"Control API {method} {path}: HTTP {response.status_code}, expected {expected}"
            )
        return response.content if raw else response.json()

    def status(self):
        return self.request("GET", "/api/control/status")["runtime"]

    def start(self):
        return self.request("POST", "/api/training/start", asdict(self.config.training))

    def close(self):
        self.http.close()


POLICY_TYPES = [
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
]
POLICY_KEYS = [
    "opened",
    "closed",
    "opened_at",
    "deadline",
    "target",
    "accepted",
    "version",
    "algorithm",
    "validation_data",
    "max_loss",
    "policy_hash",
    "input_root",
]
EVIDENCE_TYPES = [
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
]
EVIDENCE_KEYS = [
    "published",
    "aggregator",
    "action_key",
    "nonce",
    "input_root",
    "input_count",
    "algorithm",
    "policy_hash",
    "output_model_hash",
    "output_bundle_hash",
    "publication_hash",
    "statement_digest",
    "signature",
]


def readable(value):
    return "0x" + value.hex() if isinstance(value, bytes) else value


class Chain:
    def __init__(self, config, budget, *, transport=None):
        self.gm = config.gm_storage_address
        self.budget = budget
        self.http = verified_client(base_url=config.rpc_url, transport=transport)
        self.sequence = 0
        self.policy_address = self.selection_address = None

    def rpc(self, method, params):
        self.sequence += 1
        response = self.http.post(
            "",
            json={"jsonrpc": "2.0", "id": self.sequence, "method": method, "params": params},
            timeout=min(30, self.budget.remaining()),
        )
        response.raise_for_status()
        data = response.json()
        if "error" in data or "result" not in data or data.get("id") != self.sequence:
            raise RuntimeError(f"invalid or unsuccessful JSON-RPC response to {method}")
        return data["result"]

    def call(self, address, signature, output_types, args=(), input_types=(), block="latest"):
        data = "0x" + (keccak(text=signature)[:4] + encode(input_types, args)).hex()
        result = self.rpc("eth_call", [{"to": address, "data": data}, block])
        return decode(output_types, bytes.fromhex(result.removeprefix("0x")))

    def connect(self):
        if self.rpc("eth_getCode", [self.gm, "latest"]) in {"0x", "0x0"}:
            raise RuntimeError("GMStorage address has no deployed code")
        self.policy_address = self.call(self.gm, "aggregation_policy_address()", ["address"])[0]
        self.selection_address = self.call(self.gm, "aggregator_selection_address()", ["address"])[0]
        return {
            "chain_id": int(self.rpc("eth_chainId", []), 16),
            "gm_storage": self.gm,
            "aggregation_policy": self.policy_address,
            "aggregator_selection": self.selection_address,
            "device_registry": self.call(self.gm, "device_registry_address()", ["address"])[0],
        }

    def policy(self, round_number, block="latest"):
        values = self.call(
            self.policy_address, "getRoundPolicy(uint256)", POLICY_TYPES, [round_number], ["uint256"], block
        )
        return dict(zip(POLICY_KEYS, map(readable, values)))

    def evidence(self, round_number, block="latest"):
        values = self.call(
            self.policy_address,
            "getAggregationEvidence(uint256)",
            EVIDENCE_TYPES,
            [round_number],
            ["uint256"],
            block,
        )
        return dict(zip(EVIDENCE_KEYS, map(readable, values)))

    def round_flag(self, name, round_number, block="latest"):
        return self.call(self.gm, f"{name}(uint256)", ["bool"], [round_number], ["uint256"], block)[0]

    def snapshot(self, target_round=None):
        block = self.rpc("eth_blockNumber", [])
        round_number = self.call(self.gm, "getRound()", ["uint256"], block=block)[0]
        target = round_number if target_round is None else target_round
        target_completed = self.round_flag("roundCompleted", target, block)
        target_aborted = self.round_flag("roundAborted", target, block)
        current_completed, current_aborted = target_completed, target_aborted
        if target != round_number:
            current_completed = self.round_flag("roundCompleted", round_number, block)
            current_aborted = self.round_flag("roundAborted", round_number, block)
        return {
            "block": block,
            "round": round_number,
            "completed": self.call(self.gm, "getCompletedRoundCount()", ["uint256"], block=block)[0],
            "selection_round": self.call(
                self.selection_address, "lastSelectionRound()", ["uint256"], block=block
            )[0],
            "aggregator": self.call(
                self.selection_address, "getCurrentAggregator()", ["address"], block=block
            )[0],
            "model": self.call(self.gm, "getGlobalModel()", ["string"], block=block)[0],
            "target_round": target,
            "policy": self.policy(target, block),
            "evidence": self.evidence(target, block),
            "target_completed": target_completed,
            "target_aborted": target_aborted,
            "current_completed": current_completed,
            "current_aborted": current_aborted,
        }

    def finalized(self):
        fields = self.call(
            self.gm,
            "getFinalizedModelBundle()",
            ["string", "string", "string", "address", "uint256", "bytes"],
        )
        return dict(
            zip(
                ["model", "signature", "key_bundle", "aggregator", "model_round", "publisher_key"],
                map(readable, fields),
            )
        )

    def logs(self, from_block, to_block="latest"):
        return self.rpc(
            "eth_getLogs",
            [
                {
                    "address": [self.gm, self.policy_address, self.selection_address],
                    "fromBlock": from_block,
                    "toBlock": to_block,
                }
            ],
        )

    def close(self):
        self.http.close()
