"""Mined admission/authority/score experiments with bounded, attested test roles.

Production contracts and DCAP verification are used. Contributions/publications
are signed synthetic test commitments, not trained model artifacts. Action keys
remain inside six dedicated Phala roles. Operator bootstrap keys only administer
the fixture and delegate enrollment; they never impersonate an action key.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace

import httpx
import yaml
from eth_abi import decode, encode
from eth_account import Account
from eth_utils import keccak, to_checksum_address

from .clients import POLICY_TYPES, Budget, Chain
from .phala_lifecycle import PhalaLifecycle, manifest, wait_ready
from .results import CheckFailed, Results


@dataclass
class LiveContractConfig:
    scenario: str
    target: dict
    context: dict = field(default_factory=dict)
    timeout_seconds: float = 7200


def load(path):
    value = yaml.safe_load(Path(path).read_text())
    if value.pop("schema_version", None) != 1:
        raise ValueError("Schema 1 required")
    config = LiveContractConfig(**value)
    if config.scenario != "live-contract-matrix":
        raise ValueError("Unknown live experiment")
    if set(config.target["images"]) != {"approved", "unapproved"}:
        raise ValueError("Both immutable images required")
    for image in config.target["images"].values():
        if "@sha256:" not in image:
            raise ValueError("Immutable image required")
    return config


class Experiment:
    def __init__(self, config, result):
        self.config, self.result = config, result
        self.target = config.target
        self.chain = Chain(
            SimpleNamespace(rpc_url=self.target["rpc_url"], gm_storage_address=self.target["source_gm"]),
            Budget(config.timeout_seconds),
        )
        self.api = PhalaLifecycle(os.environ["PHALA_CLOUD_API_KEY"])
        self.http = httpx.Client(timeout=180, trust_env=False, follow_redirects=False)
        self.owner = Account.from_key(os.environ["W0_PRIVATE_KEY"])
        self.apps = []
        self.roles = []
        self.registry = None
        self.contracts = {}
        self.chain_id = int(self.chain.rpc("eth_chainId", []), 16)
        self.owner_nonce = int(self.chain.rpc("eth_getTransactionCount", [self.owner.address, "pending"]), 16)
        self.result.check("expected_chain", self.chain_id, self.target["chain_id"])

    def call(self, address, signature, types, args=(), inputs=()):
        return self.chain.call(address, signature, types, args, inputs)

    def owner_tx(self, to=None, data="0x", value=0):
        tx = {
            "nonce": self.owner_nonce,
            "chainId": self.chain_id,
            "gas": 120_000_000,
            "gasPrice": int(self.chain.rpc("eth_gasPrice", []), 16),
            "value": value,
            "data": data,
        }
        if to:
            tx["to"] = to_checksum_address(to)
        signed = self.owner.sign_transaction(tx)
        txhash = self.chain.rpc("eth_sendRawTransaction", ["0x" + signed.raw_transaction.hex()])
        self.owner_nonce += 1
        for _ in range(300):
            receipt = self.chain.rpc("eth_getTransactionReceipt", [txhash])
            if receipt:
                if int(receipt["status"], 16) != 1:
                    raise ValueError("Fixture administration reverted")
                self.result.observe(
                    "fixture-administration",
                    {
                        "receipt": receipt,
                        "raw_transaction": "0x" + signed.raw_transaction.hex(),
                        "transaction_hash": txhash,
                        "call": {"from": self.owner.address, "to": to, "data": data, "value": hex(value)},
                    },
                )
                return receipt
            time.sleep(0.2)
        raise TimeoutError("Administration receipt unavailable")

    def admin(self, address, signature, types, args):
        data = "0x" + (keccak(text=signature)[:4] + encode(types, args)).hex()
        return self.owner_tx(address, data)

    def deploy(self, name, types, args):
        path = Path(self.target["contract_artifacts"]) / f"{name}.sol" / f"{name}.json"
        artifact = json.loads(path.read_text())
        metadata = artifact.get("metadata", {})
        if isinstance(metadata, str):
            metadata = json.loads(metadata)
        root = Path(self.target["vita_repo"]) / "smart_contracts"
        for source, record in metadata.get("sources", {}).items():
            if source.startswith("src/"):
                actual = "0x" + keccak((root / source).read_bytes()).hex()
                if record.get("keccak256") != actual:
                    raise ValueError("Compiled source differs from current contract source: " + source)
        if "src/core/" + name + ".sol" not in metadata.get("sources", {}):
            raise ValueError("Source-bound compiler metadata required")
        bytecode = artifact["bytecode"]["object"].removeprefix("0x")
        receipt = self.owner_tx(data="0x" + bytecode + encode(types, args).hex())
        address = receipt["contractAddress"]
        self.contracts[name] = address
        self.result.write("deployed-contracts.json", self.contracts)
        self.result.observe(
            "deployed-bytecode",
            {
                "name": name,
                "artifact_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "address": address,
                "code_sha256": hashlib.sha256(
                    bytes.fromhex(self.chain.rpc("eth_getCode", [address, "latest"])[2:])
                ).hexdigest(),
            },
        )
        return address

    def prepare(self):
        # Archive the accepted source state before freeing the six completed slots.
        source_before = list(
            self.call(
                self.target["source_gm"],
                "getFinalizedModelBundle()",
                ["string", "string", "string", "address", "uint256", "bytes"],
            )
        )
        self.result.write("source-model-before.json", source_before)
        # The preceding suite actually restarted the sole inference workload.
        # Verify the availability consequence separately from HTTP auth rejection.
        if self.target.get("restarted_receiver_record"):
            record = json.loads(Path(self.target["restarted_receiver_record"]).read_text())
            self.result.check("whole_restart:positive_before", record["positive_before"]["code"], "ACCEPTED")
            self.result.check(
                "whole_restart:provider_transition", record["provider_stop_start_confirmed"], True
            )
            auth = (os.environ["UI_BASIC_AUTH_USERNAME"], os.environ["UI_BASIC_AUTH_PASSWORD"])
            origin = self.target["agent_url"]
            r = self.http.post(origin + "/api/sessions", auth=auth, json={})
            r.raise_for_status()
            session = r.json()["session"]
            r = self.http.post(
                origin + "/api/chat",
                auth=auth,
                json={"session_id": session["id"], "message": "fetch_latest_verified_tee_model_bundle"},
            )
            r.raise_for_status()
            current = r.json()["session"]
            assistant = current["messages"][-1]
            events = assistant.get("events", [])
            self.result.check(
                "whole_restart:explicit_agent_error",
                len(events) == 1 and events[0].get("type") == "error",
                True,
            )
            self.result.check(
                "whole_restart:no_verified_claim",
                assistant.get("content", "").startswith("The agent could not complete this request:"),
                True,
            )
            self.result.observe(
                "whole_restart:availability",
                {
                    "receiver_app_id": record["app_id"],
                    "agent_session_id": current["id"],
                    "error_detail_sha256": hashlib.sha256(events[0]["detail"].encode()).hexdigest(),
                    "scope": "whole-workload restart; receiver unavailable; no HTTP replay-rejection claim",
                },
            )
            self.result.check(
                "whole_restart:accepted_publication_preserved",
                list(
                    self.call(
                        self.target["source_gm"],
                        "getFinalizedModelBundle()",
                        ["string", "string", "string", "address", "uint256", "bytes"],
                    )
                )
                == source_before,
                True,
            )
        for identity in self.target["retired_workers"]:
            metadata = self.api.request("GET", "/cvms/" + identity["cvm_id"])
            if metadata["app_id"] != identity["app_id"]:
                raise ValueError("Retired worker identity changed")
            self.api.request("DELETE", "/cvms/" + identity["cvm_id"])
            time.sleep(1)
        source_registry = self.call(self.target["source_gm"], "device_registry_address()", ["address"])[0]
        verifier = self.call(source_registry, "tdxV4Attestation()", ["address"])[0]
        self.registry = self.deploy("DeviceRegistry", ["bytes32"], [secrets.token_bytes(32)])
        self.selector = self.deploy("AggregatorSelection", ["address"], [self.owner.address])
        self.gm = self.deploy(
            "GMStorage",
            ["address", "address", "string"],
            [self.registry, self.selector, "chapter7-public-bootstrap"],
        )
        self.policy = self.deploy("AggregationPolicy", ["address"], [self.gm])
        self.admin(self.registry, "setTdxV4Attestation(address)", ["address"], [verifier])
        digest = bytes.fromhex(self.target["images"]["approved"].split("@sha256:")[1])
        self.admin(self.registry, "setExpectedWorkerImageDigest(bytes32)", ["bytes32"], [digest])
        self.admin(self.gm, "setAggregationPolicyAddress(address)", ["address"], [self.policy])
        self.admin(self.selector, "setGMStorageAddress(address)", ["address"], [self.gm])
        self.admin(self.policy, "configureDefaultPolicy(uint32,uint64)", ["uint32", "uint64"], [5, 120])
        # First prove the complete enrollment path with one role, before allocating the others.
        self.create_role(0, "approved")
        first = self.role(self.roles[0], "enrollment-evidence")
        canonical = json.loads(first["app_compose"])
        # Freeze only the two explicit role flags and the managed gateways actually
        # assigned by this evaluation region. Image and other security fields remain pinned.
        for role_flag in ("0", "1"):
            for gateway in ("dstack-pha-prod5.phala.network", "dstack-pha-prod9.phala.network"):
                text = canonical["docker_compose_file"]
                text = re.sub(
                    r"^      TEE_INFERENCE_ENABLED: .+$",
                    "      TEE_INFERENCE_ENABLED: '" + role_flag + "'",
                    text,
                    flags=re.M,
                )
                text = re.sub(
                    r"^      DSTACK_GATEWAY_DOMAIN: .+$",
                    "      DSTACK_GATEWAY_DOMAIN: " + gateway,
                    text,
                    flags=re.M,
                )
                selected = {**canonical, "docker_compose_file": text}
                raw = json.dumps(selected, separators=(",", ":")).encode()
                policy = self.call(self.registry, "workerPolicyHash(bytes)", ["bytes32"], [raw], ["bytes"])[0]
                self.admin(
                    self.registry,
                    "setWorkerPolicyHashAllowed(bytes32,bool)",
                    ["bytes32", "bool"],
                    [policy, True],
                )
        roster = [os.environ[f"W{i}_ACCOUNT_ADDRESS"] for i in range(6)]
        self.admin(self.registry, "commitRunRoster(address[])", ["address[]"], [roster])
        self.enroll(self.roles[0])
        # Provision independently, then let their boots overlap within the six-slot quota.
        for slot in range(1, 6):
            self.create_role(slot, "unapproved" if slot == 5 else "approved", defer=True)
        with ThreadPoolExecutor(max_workers=2) as pool:
            ready = list(pool.map(self.ready_role, self.roles[1:]))
        for role, public in zip(self.roles[1:], ready):
            self.bind_role(role, public)
        for role in self.roles[1:5]:
            self.enroll(role)
        bad = self.roles[5]
        bad_evidence = self.role(bad, "enrollment-evidence")
        self.result.write("unapproved-enrollment-evidence.json", bad_evidence)
        # Fresh genuine quote is appraised even though the image policy rejects earlier on-chain.
        self.appraise(bad_evidence)
        before = self.call(
            self.registry, "registrationNonces(address)", ["uint256"], [bad["participant"]], ["address"]
        )[0]
        bad_tx = self.role(bad, "enroll")
        self.reject("unapproved_enrollment", bad_tx, "worker image digest mismatch")
        self.result.check(
            "unapproved_nonce_unchanged",
            self.call(
                self.registry, "registrationNonces(address)", ["uint256"], [bad["participant"]], ["address"]
            )[0],
            before,
        )
        self.result.check(
            "unapproved_no_authority",
            self.call(self.registry, "isAuthorized(address)", ["bool"], [bad["participant"]], ["address"])[0],
            False,
        )
        # Replace only the declined test image in its existing application.
        self.result.write("declined-role-identity.json", dict(bad))
        previous_process = bad["process_instance_id"]
        self.api.update(bad["cvm_id"], self.role_manifest(5, "approved", gateway=bad["gateway"]))
        bad["variant"] = "approved"
        public = wait_ready(bad["origin"], None, seconds=900, previous_process=previous_process)
        self.bind_role(bad, public)
        self.enroll(bad)
        self.result.check("roster_frozen", self.call(self.registry, "runRosterFrozen()", ["bool"])[0], True)
        self.result.write(
            "registered-role-inventory.json",
            [{k: v for k, v in r.items() if k not in {"evidence"}} for r in self.roles],
        )

    def role_manifest(self, slot, variant, *, gateway=None):
        m = manifest(self.target["images"][variant], ephemeral=True)
        m["name"] = "chapter7-live-role"
        d = yaml.safe_load(m["docker_compose_file"])
        service = d["services"]["dfl-worker"]
        service["restart"] = "no"
        service["volumes"] = ["/var/run/dstack.sock:/var/run/dstack.sock"]
        d.pop("volumes", None)
        service["environment"].update(
            ACCOUNT_ADDRESS=os.environ[f"W{slot}_ACCOUNT_ADDRESS"],
            TEE_INFERENCE_ENABLED="1" if slot == 0 else "0",
            RPC_URL=self.target["rpc_url"],
            REGISTRY_ADDRESS=self.registry,
            GM_STORAGE_ADDRESS=self.gm,
            AGGREGATOR_ADDRESS=self.selector,
            AGGREGATION_POLICY_ADDRESS=self.policy,
            EXPECTED_CHAIN_ID=str(self.chain_id),
            DSTACK_GATEWAY_DOMAIN=gateway or self.target["gateway_domain"],
        )
        service["environment"].pop("EVALUATION_ALL_KEYS", None)

        class Indented(yaml.SafeDumper):
            def increase_indent(self, flow=False, indentless=False):
                return super().increase_indent(flow, False)

        m["docker_compose_file"] = yaml.dump(d, sort_keys=False, Dumper=Indented)
        return m

    def create_role(self, slot, variant, *, defer=False):
        name = "chapter7-live-role-" + str(slot) + "-" + secrets.token_hex(3)
        identifier, app = self.api.create(
            name, self.role_manifest(slot, variant), {"PRIVATE_KEY": os.environ[f"W{slot}_PRIVATE_KEY"]}
        )
        metadata = self.api.request("GET", "/cvms/" + identifier)
        gateway = metadata.get("gateway", {}).get("base_domain")
        if not gateway or not gateway.endswith(".phala.network"):
            raise ValueError("Assigned gateway unavailable")
        role = {
            "name": name,
            "cvm_id": identifier,
            "app_id": app,
            "slot": slot,
            "variant": variant,
            "participant": os.environ[f"W{slot}_ACCOUNT_ADDRESS"].lower(),
            "origin": "https://" + app + "-8001." + gateway,
            "gateway": gateway,
        }
        self.apps.append(role)
        self.roles.append(role)
        self.result.write("created-applications.json", self.apps)
        if not defer:
            self.bind_role(role, self.ready_role(role))

    def ready_role(self, role):
        if role["gateway"] != self.target["gateway_domain"]:
            self.api.update(
                role["cvm_id"], self.role_manifest(role["slot"], role["variant"], gateway=role["gateway"])
            )
        return wait_ready(role["origin"], None, seconds=900)

    def bind_role(self, role, public):
        slot = role["slot"]
        variant = role["variant"]
        self.result.check(f"role{slot}:{variant}:participant", public["participant"], role["participant"])
        role["action_key"] = public["action_key"]
        role["process_instance_id"] = public["process_instance_id"]
        self.owner_tx(role["action_key"], value=10**19)
        self.result.write("created-applications.json", self.apps)

    def role(self, role, operation, **extra):
        challenge = secrets.token_hex(32)
        r = self.http.post(
            role["origin"] + "/v1/evaluation/contract",
            headers={"Authorization": "Bearer " + os.environ[f"W{role['slot']}_PRIVATE_KEY"]},
            json={"challenge": challenge, "operation": operation, **extra},
        )
        if r.status_code == 503 and r.headers.get("content-type", "").startswith("application/json"):
            raise RuntimeError(
                "Bounded role operation unavailable: " + str(r.json().get("error_type", "unknown"))
            )
        r.raise_for_status()
        value = r.json()
        if value.get("challenge") != challenge or value.get("operation") != operation:
            raise ValueError("Role response binding mismatch")
        if "receipt" in value:
            actual = self.chain.rpc("eth_getTransactionReceipt", [value["transaction_hash"]])
            if actual is None or actual["transactionHash"].lower() != value["transaction_hash"].lower():
                raise ValueError("Mined receipt unavailable")
            value["mined_receipt"] = actual
            self.result.check(operation + ":mined_sender", actual["from"].lower(), role["action_key"].lower())
            self.result.check(
                operation + ":mined_destination", actual["to"].lower(), value["call"]["to"].lower()
            )
            self.result.observe(
                "signed-mined-operation",
                {
                    "slot": role["slot"],
                    "operation": operation,
                    "challenge": challenge,
                    "call": value["call"],
                    "receipt": actual,
                    "raw_transaction": value["raw_transaction"],
                },
            )
        return value

    def appraise(self, evidence):
        from agent.tee_inference_client import _verify_rtmr3
        from transport_security.attestation import verify_quote_with_phala

        q = bytes.fromhex(evidence["quote"].removeprefix("0x"))
        report = bytes.fromhex(evidence["report_data"][2:])
        appraisal = verify_quote_with_phala(q, report)
        self.result.check("quote_online:" + evidence["app_id"], appraisal["verified"], True)
        events, _ = _verify_rtmr3(evidence["event_log"], q)
        compose = [e for e in events if e.get("event") == "compose-hash"]
        self.result.check(
            "quote_measured_compose:" + evidence["app_id"],
            len(compose) == 1
            and compose[0]["event_payload"] == hashlib.sha256(evidence["app_compose"].encode()).hexdigest(),
            True,
        )
        self.result.observe(
            "online-appraisal",
            {"app_id": evidence["app_id"], "quote_sha256": hashlib.sha256(q).hexdigest(), "verified": True},
        )

    def enroll(self, role):
        evidence = self.role(role, "enrollment-evidence")
        self.appraise(evidence)
        self.result.write(f"enrollment-role-{role['slot']}.json", evidence)
        tx = self.role(role, "enroll")
        self.success(f"role{role['slot']}:full_dcap_enrollment", tx)
        self.result.check(
            f"role{role['slot']}:action_key",
            self.call(self.registry, "actionKeys(address)", ["address"], [role["participant"]], ["address"])[
                0
            ].lower(),
            role["action_key"].lower(),
        )

    def success(self, name, tx):
        self.result.check(name + ":mined_success", int(tx["mined_receipt"]["status"], 16), 1)

    def reject(self, name, tx, expected):
        self.result.check(name + ":mined_revert", int(tx["mined_receipt"]["status"], 16), 0)
        # Reevaluate the actual signed call at the preceding block for its exact guard.
        block = hex(int(tx["mined_receipt"]["blockNumber"], 16) - 1)
        self.chain.sequence += 1
        r = self.chain.http.post(
            "",
            json={
                "jsonrpc": "2.0",
                "id": self.chain.sequence,
                "method": "eth_call",
                "params": [tx["call"], block],
            },
            timeout=60,
        )
        r.raise_for_status()
        error = r.json().get("error", {})
        data = error.get("data", "")
        if isinstance(data, dict):
            data = data.get("data", "")
        if not isinstance(data, str) or not data.startswith("0x08c379a0"):
            raise ValueError("Exact revert reason unavailable")
        reason = decode(["string"], bytes.fromhex(data[10:]))[0]
        self.result.check(name + ":specified_guard", reason, expected)

    def score(self, role):
        return int(
            self.call(self.gm, "getContribution(address)", ["uint256"], [role["participant"]], ["address"])[0]
        )

    def aggregator(self):
        address = self.call(self.selector, "getCurrentAggregator()", ["address"])[0].lower()
        return next(r for r in self.roles if r["participant"] == address)

    def round(self):
        return int(self.call(self.gm, "getRound()", ["uint256"])[0])

    def operation(self, role, name, **kwargs):
        tx = self.role(role, name, **kwargs)
        self.success(name + ":" + str(self.round()), tx)
        return tx

    def submission(self, aggregator, worker):
        c = self.role(worker, "contribution")
        self.operation(aggregator, "submit", commitment=c)
        return c

    def completed_round(self, skip=None):
        a = self.aggregator()
        n = self.round()
        self.operation(a, "open", round=n)
        for worker in self.roles:
            if worker is not a and worker is not skip:
                self.submission(a, worker)
        self.operation(a, "close", round=n)
        self.operation(a, "publish", round=n)
        self.operation(self.roles[0], "select")

    def matrix(self):
        a = self.aggregator()
        self.operation(a, "open", round=0)
        self.operation(a, "close", round=0)
        self.operation(a, "publish", round=0)
        self.operation(self.roles[0], "select")
        a = self.aggregator()
        n = self.round()
        w = next(r for r in self.roles if r is not a)
        self.operation(a, "open", round=n)
        before = self.score(w)
        c = self.submission(a, w)
        self.result.check("accepted_contribution:one_credit", self.score(w) - before, 1)
        before = self.score(w)
        retry = self.role(a, "submit", commitment=c)
        self.success("identical_retry", retry)
        self.result.check("identical_retry:no_extra_credit", self.score(w), before)
        conflict = self.role(w, "contribution", variant="conflicting")
        self.reject(
            "conflicting_retry",
            self.role(a, "submit", commitment=conflict),
            "Conflicting model submission hash",
        )
        self.reject(
            "early_timeout_vote",
            self.role(w, "timeout-vote", round=n, aggregator=a["participant"]),
            "submission window is still active",
        )
        self.operation(a, "close", round=n)
        other = next(r for r in self.roles if r is not a and r is not w)
        self.reject(
            "unauthorized_penalty",
            self.role(
                other,
                "penalty",
                round=n,
                aggregator=a["participant"],
                target=w["participant"],
                reason="missed_model_deadline",
            ),
            "Caller is not the current aggregator",
        )
        self.reject(
            "accepted_worker_penalty",
            self.role(
                a,
                "penalty",
                round=n,
                aggregator=a["participant"],
                target=w["participant"],
                reason="missed_model_deadline",
            ),
            "Cannot penalize submitted model",
        )
        before = self.score(a)
        self.operation(a, "publish", round=n)
        self.result.check("finalized_aggregation:one_credit", self.score(a) - before, 1)
        self.operation(self.roles[0], "select")
        self.completed_round()
        # Build a strictly positive non-aggregator target without forging score state.
        for _ in range(4):
            a = self.aggregator()
            candidates = [r for r in self.roles if r is not a and self.score(r) >= 2]
            if candidates:
                break
            self.completed_round()
        else:
            raise ValueError("Positive penalty target unavailable")
        target = candidates[0]
        n = self.round()
        self.operation(a, "open", round=n)
        for worker in self.roles:
            if worker is not a and worker is not target:
                self.submission(a, worker)
        self.operation(a, "close", round=n)
        scores = {r["participant"]: self.score(r) for r in self.roles}
        self.operation(
            a,
            "penalty",
            round=n,
            aggregator=a["participant"],
            target=target["participant"],
            reason="missed_model_deadline",
        )
        self.result.check(
            "positive_penalty:exact_decrement", self.score(target), scores[target["participant"]] - 1
        )
        second = self.operation(
            a,
            "penalty",
            round=n,
            aggregator=a["participant"],
            target=target["participant"],
            reason="missed_model_deadline",
        )
        self.result.check(
            "duplicate_penalty:no_extra_decrement", self.score(target), scores[target["participant"]] - 1
        )
        event = "0x" + keccak(text="ContributionDecremented(uint256,address,uint256,string)").hex()
        self.result.check(
            "duplicate_penalty:no_extra_event",
            sum(x["topics"][0].lower() == event for x in second["mined_receipt"]["logs"]),
            0,
        )
        for worker in self.roles:
            if worker is not target:
                self.result.check(
                    "positive_penalty:other_score:" + str(worker["slot"]),
                    self.score(worker),
                    scores[worker["participant"]],
                )
        self.result.observe(
            "positive-penalty-values",
            {
                "before": scores[target["participant"]],
                "after": self.score(target),
                "participant": target["participant"],
                "round": n,
            },
        )
        self.operation(a, "publish", round=n)
        self.operation(self.roles[0], "select")
        a = self.aggregator()
        n = self.round()
        reporters = [r for r in self.roles if r is not a]
        self.operation(a, "open", round=n)
        accepted = []
        for worker in reporters[:2]:
            self.submission(a, worker)
            accepted.append(worker["participant"])
        before_state = list(
            self.call(
                self.gm,
                "getFinalizedModelBundle()",
                ["string", "string", "string", "address", "uint256", "bytes"],
            )
        )
        deadline = self.call(self.policy, "getRoundPolicy(uint256)", POLICY_TYPES, [n], ["uint256"])[3]
        while int(self.chain.rpc("eth_getBlockByNumber", ["latest", False])["timestamp"], 16) <= deadline:
            # Anvil mines on transactions, use a harmless signed owner self-transfer.
            self.owner_tx(self.owner.address)
            time.sleep(2)
        self.reject(
            "ineligible_vote",
            self.role(a, "timeout-vote", round=n, aggregator=a["participant"]),
            "aggregator cannot report itself",
        )
        self.operation(reporters[0], "timeout-vote", round=n, aggregator=a["participant"])

        def votes():
            return int(
                self.call(
                    self.selector,
                    "timeoutReportCount(uint256,address)",
                    ["uint256"],
                    [n, a["participant"]],
                    ["uint256", "address"],
                )[0]
            )

        before = votes()
        self.reject(
            "duplicate_vote",
            self.role(reporters[0], "timeout-vote", round=n, aggregator=a["participant"]),
            "timeout already reported",
        )
        self.result.check("duplicate_vote:count_preserved", votes(), before)
        for worker in reporters[1:3]:
            self.operation(worker, "timeout-vote", round=n, aggregator=a["participant"])
        self.result.check("timeout:round_advanced", self.round(), n + 1)
        self.result.check(
            "timeout:former_aggregator_replaced", self.aggregator()["participant"] != a["participant"], True
        )
        self.reject(
            "former_aggregator_publish",
            self.role(a, "publish", round=n),
            "Caller is not the current aggregator",
        )
        self.result.check(
            "former_aggregator:publication_preserved",
            list(
                self.call(
                    self.gm,
                    "getFinalizedModelBundle()",
                    ["string", "string", "string", "address", "uint256", "bytes"],
                )
            )
            == before_state,
            True,
        )
        for worker in accepted:
            self.result.check(
                "timeout:accepted_record_preserved:" + worker,
                self.call(
                    self.gm,
                    "hasSubmittedModel(uint256,address)",
                    ["bool"],
                    [n, worker],
                    ["uint256", "address"],
                )[0],
                True,
            )

    def delete_role(self, role):
        metadata = self.api.request("GET", "/cvms/" + role["cvm_id"])
        if metadata["app_id"] != role["app_id"] or metadata["name"] != role["name"]:
            raise ValueError("Cleanup identity changed")
        self.api.request("DELETE", "/cvms/" + role["cvm_id"])
        role["deleted"] = True
        self.result.write("created-applications.json", self.apps)
        time.sleep(1)

    def close(self):
        failures = []
        for role in self.apps:
            if role.get("deleted"):
                continue
            try:
                self.delete_role(role)
            except Exception:
                failures.append(role["cvm_id"])
        self.http.close()
        self.api.close()
        self.chain.close()
        if failures:
            raise RuntimeError("Dedicated test applications could not be removed")


def run(config, output):
    result = Results(Path(output), config)
    experiment = None
    result.data["boundary"] = (
        "production contracts, genuine DCAP enrollment, real signed mined operations; synthetic public commitments"
    )
    try:
        experiment = Experiment(config, result)
        experiment.prepare()
        experiment.matrix()
        result.data["status"] = "PASS"
    except CheckFailed:
        result.data["status"] = "FAIL"
        result.data["errors"].append("A predeclared live contract oracle failed")
    except Exception as error:
        result.data["status"] = "ERROR"
        result.data["errors"].append("Live fixture operation unavailable: " + type(error).__name__)
        import traceback

        traceback.print_exc()
    finally:
        if experiment:
            try:
                experiment.close()
            except Exception:
                result.data["status"] = "ERROR"
                result.data["errors"].append("Fixture cleanup unconfirmed")
        result.save()
    return result.data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("results") / secrets.token_hex(16))
    parser.add_argument("--publish-artifacts", type=Path)
    args = parser.parse_args(argv)
    report = None
    try:
        report = run(load(args.config), args.output)
    finally:
        if args.publish_artifacts and (args.output / "result.json").exists():
            import shutil

            args.publish_artifacts.mkdir(parents=True, exist_ok=True)
            for name in ["result.json", "junit.xml"]:
                shutil.copyfile(args.output / name, args.publish_artifacts / name)
            with zipfile.ZipFile(
                args.publish_artifacts / "run-artifacts.zip", "w", zipfile.ZIP_DEFLATED
            ) as archive:
                for p in args.output.iterdir():
                    if p.is_file() and p.suffix in {".json", ".jsonl", ".xml"} and ".private." not in p.name:
                        archive.write(p, p.name)
    return 0 if report and report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
