"""Export read-only accepted history and encrypted artifacts from a pinned domain.

The output policy is a candidate pin. Its digest/domain/anchor must be selected
through the experiment's trusted channel before handing the archive to an auditor.
Neither this export nor the offline auditor authenticates arbitrary RPC state
without that external trust decision.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from types import SimpleNamespace

import httpx

from .clients import Budget, Chain
from .config import _url
from .training_audit import audit_history, export_history


def export(chain, root, *, expected_chain_id, expected_registry, fetch):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=False)
    history = export_history(chain)
    system = history["system"]
    if (
        system["chain_id"] != expected_chain_id
        or system["device_registry"].lower() != expected_registry.lower()
    ):
        raise ValueError("exported ledger differs from the selected domain")
    if not history["rounds"]:
        raise ValueError("no finalized publications to export")
    manifest, artifacts = {}, {}
    artifact_root = root / "artifacts"
    artifact_root.mkdir()
    for entry in history["rounds"]:
        n = str(entry["round"])
        artifacts[n], manifest[n] = {}, {}
        for name, cid in zip(("bundle", "signature", "key-bundle"), entry["cids"]):
            if not isinstance(cid, str) or not re.fullmatch(r"[A-Za-z0-9]{1,256}", cid):
                raise ValueError("invalid artifact CID")
            raw = fetch(cid)
            if not isinstance(raw, bytes) or not 0 < len(raw) <= 32 * 1024 * 1024:
                raise ValueError("encrypted artifact absent or oversized")
            filename = f"round-{n}-{name}.bin"
            (artifact_root / filename).write_bytes(raw)
            artifacts[n][name], manifest[n][name] = raw, filename
    last = history["rounds"][-1]
    policy = {
        "schema_version": 1,
        "expected_system": system,
        "anchor_hash": history["anchor"]["hash"],
        "expected_model": {"model_round": last["round"] + 1, "model": last["cids"][0]},
    }
    # Validate every exported signature, ordered root and exact ciphertext now.
    audit_history(history, policy, artifacts=artifacts)
    raw = (json.dumps(history, indent=2) + "\n").encode()
    policy["history_sha256"] = hashlib.sha256(raw).hexdigest()
    (root / "training-history.json").write_bytes(raw)
    (root / "training-policy.json").write_text(json.dumps(policy, indent=2) + "\n")
    (artifact_root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return policy


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rpc-url", required=True)
    parser.add_argument("--gm-storage", required=True)
    parser.add_argument("--expected-chain-id", type=int, required=True)
    parser.add_argument("--expected-registry", required=True)
    parser.add_argument("--gateway-url", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    _url(args.rpc_url, "rpc_url")
    _url(args.gateway_url, "gateway_url")
    config = SimpleNamespace(rpc_url=args.rpc_url, gm_storage_address=args.gm_storage)
    chain = Chain(config, Budget(900))
    try:
        with httpx.Client(trust_env=False, follow_redirects=False) as client:

            def fetch(cid):
                with client.stream("GET", args.gateway_url.rstrip("/") + "/" + cid, timeout=60) as reply:
                    reply.raise_for_status()
                    pieces, size = [], 0
                    for piece in reply.iter_bytes():
                        size += len(piece)
                        if size > 32 * 1024 * 1024:
                            raise ValueError("artifact size limit")
                        pieces.append(piece)
                    return b"".join(pieces)

            policy = export(
                chain,
                args.output,
                expected_chain_id=args.expected_chain_id,
                expected_registry=args.expected_registry,
                fetch=fetch,
            )
        print(json.dumps({"history_sha256": policy["history_sha256"], "anchor_hash": policy["anchor_hash"]}))
        return 0
    finally:
        chain.close()


if __name__ == "__main__":
    raise SystemExit(main())
