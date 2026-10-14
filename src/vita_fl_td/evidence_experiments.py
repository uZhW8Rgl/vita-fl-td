"""SMEW/SMA experiments against genuine archived evidence and live chain history.

Mutations are applied to memory-only copies. Inner-validator cases deliberately
bypass archive digest pins and report that boundary; the original trust policy
and original files are never modified. Unexpected failures remain ERROR.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import secrets
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .config import _json_context, _positive
from .results import CheckFailed, Results
from .training_audit import TrainingAuditError, audit_history


@dataclass
class EvidenceConfig:
    scenario: str
    target: dict
    context: dict = field(default_factory=dict)
    timeout_seconds: float = 1800

    def validate(self):
        if self.scenario not in {"training-mutations", "inference-mutations", "live-score-history"}:
            raise ValueError("unknown evidence experiment")
        _json_context(self.target, "target")
        _json_context(self.context, "context")
        _positive(self.timeout_seconds, "timeout_seconds")
        for key in (
            ("policy_file", "history_file", "artifact_directory")
            if self.scenario == "training-mutations"
            else ("policy_file", "archive_file", "vita_repo")
            if self.scenario == "inference-mutations"
            else ("policy_file",)
        ):
            if not isinstance(self.target.get(key), str) or not Path(self.target[key]).exists():
                raise ValueError("existing pinned inputs required: " + key)
        if self.scenario == "training-mutations":
            rounds = self.target.get("expected_rounds")
            if not isinstance(rounds, list) or not rounds or any(type(n) is not int for n in rounds):
                raise ValueError("independently selected complete round sequence required")
        if self.scenario == "inference-mutations" and self.target.get("owner") is not True:
            raise ValueError("owner capability required for exact-I/O mutation campaign")
        if "cross_session_substitution" in self.target and (
            self.scenario != "inference-mutations"
            or type(self.target["cross_session_substitution"]) is not bool
        ):
            raise ValueError("cross-session substitution requires an explicit inference boolean")


def load(path):
    value = yaml.safe_load(Path(path).read_text())
    if not isinstance(value, dict) or value.pop("schema_version", None) != 1:
        raise ValueError("evidence experiment schema 1 required")
    config = EvidenceConfig(**value)
    config.validate()
    return config


def sha(value):
    return hashlib.sha256(value).hexdigest()


class EvidenceRejection(ValueError):
    """Classified local cryptographic rejection, without private exception text."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


def changed_hex(value):
    return "0x" + bytes([bytes.fromhex(value[2:])[0] ^ 1]).hex() + value[4:]


def changed_signature(value):
    # Change recovery parity while retaining a syntactically valid low-s signature.
    return value[:-2] + ("1c" if value[-2:] == "1b" else "1b")


def expect_rejection(result, name, verify, expected, *, boundary, evidence_sha256=None):
    """Only a predeclared typed rejection can satisfy the security oracle."""
    observed = None
    try:
        verify()
    except (TrainingAuditError, EvidenceRejection) as exc:
        observed = exc.code
    except Exception as exc:
        from .transparency_air_audit import AirAuditError
        from .transparency_sello_audit import SelloAuditError

        if isinstance(exc, (AirAuditError, SelloAuditError)):
            observed = exc.stage + ":" + exc.code
        else:
            # A provider outage, parser bug or unclassified exception is not
            # evidence that the intended protection rejected the alteration.
            raise
    record = {
        "name": name,
        "expected_rejection": expected,
        "observed_rejection": observed,
        "boundary": boundary,
        "evidence_sha256": evidence_sha256,
    }
    result.observe("mutation", record)
    result.check(name, observed, expected)


def training(result, config):
    target = config.target
    policy = json.loads(Path(target["policy_file"]).read_text())
    source = Path(target["history_file"])
    raw = source.read_bytes()
    result.check("original_history_pin", sha(raw), policy["history_sha256"])
    history = json.loads(raw)
    root = Path(target["artifact_directory"]).resolve()
    manifest = json.loads((root / "manifest.json").read_text())
    artifacts = {}
    source_hashes = {
        str(source): sha(raw),
        target["policy_file"]: sha(Path(target["policy_file"]).read_bytes()),
    }
    for n, files in manifest.items():
        artifacts[n] = {}
        for name, filename in files.items():
            path = (root / filename).resolve()
            if not path.is_relative_to(root) or path.stat().st_size > 32 * 1024 * 1024:
                raise ValueError("bounded encrypted artifact required")
            artifacts[n][name] = path.read_bytes()
            source_hashes[str(path)] = sha(artifacts[n][name])
    positive = audit_history(history, policy, artifacts=artifacts)
    result.check(
        "complete_expected_round_sequence",
        [c["round"] for c in positive["checks"]],
        target["expected_rounds"],
    )
    result.check(
        "original_encrypted_artifacts_verified",
        all(c["encrypted_artifacts_verified"] for c in positive["checks"]),
    )
    result.write("training-positive-audit.json", positive)
    result.data["accepted_contributions"] = sum(c["input_count"] for c in positive["checks"])
    result.data["published_rounds"] = len(positive["checks"])
    learned = next(i for i, r in enumerate(history["rounds"]) if len(r["accepted"]) >= 2)
    entry = history["rounds"][learned]
    mutations = []

    def case(name, path, value, code):
        mutations.append((name, path, value, code))

    prefix = ["rounds", learned]
    item = prefix + ["accepted", 0]
    case("history_domain", ["system", "chain_id"], history["system"]["chain_id"] + 1, "WRONG_HISTORY_DOMAIN")
    case("history_anchor", ["anchor", "hash"], changed_hex(history["anchor"]["hash"]), "WRONG_HISTORY_ANCHOR")
    case(
        "parent_publication",
        prefix + ["parent_publication_hash"],
        changed_hex(entry["parent_publication_hash"]),
        "PARENT_PUBLICATION_MISMATCH",
    )
    case("unfinished_round", prefix + ["policy", "closed"], False, "ROUND_NOT_FINALIZED")
    case("aborted_publication", prefix + ["aborted"], True, "ROUND_NOT_ACCEPTED")
    case("contribution_round", item + ["round"], entry["round"] + 1, "INPUT_CONTEXT_MISMATCH")
    case("contribution_authority", item + ["worker_authorized"], False, "UNAUTHORIZED_CONTRIBUTION")
    case("acceptance_sender", item + ["sender_action_key"], "0x" + "ab" * 20, "WRONG_ACCEPTANCE_AUTHORITY")
    case(
        "contribution_parent",
        item + ["parent_model_hash"],
        changed_hex(entry["accepted"][0]["parent_model_hash"]),
        "PARENT_MODEL_MISMATCH",
    )
    for name in ("model_hash", "package_hash"):
        case(
            "contribution_" + name,
            item + [name],
            changed_hex(entry["accepted"][0][name]),
            "CONTRIBUTION_SIGNATURE_MISMATCH",
        )
    case("contribution_nonce", item + ["nonce"], 2**200, "CONTRIBUTION_SIGNATURE_MISMATCH")
    case(
        "contribution_signature",
        item + ["signature"],
        changed_signature(entry["accepted"][0]["signature"]),
        "CONTRIBUTION_SIGNATURE_MISMATCH",
    )
    case(
        "ordered_commitment",
        item + ["commitment"],
        changed_hex(entry["accepted"][0]["commitment"]),
        "ACCEPTED_COMMITMENT_MISMATCH",
    )
    case(
        "ordered_input_root",
        prefix + ["policy", "input_root"],
        changed_hex(entry["policy"]["input_root"]),
        "INPUT_ROOT_MISMATCH",
    )
    case(
        "accepted_input_count",
        prefix + ["aggregation", "input_count"],
        len(entry["accepted"]) + 1,
        "INPUT_COUNT_MISMATCH",
    )
    case("missing_accepted_input", prefix + ["accepted"], entry["accepted"][:-1], "INPUT_COUNT_MISMATCH")
    case(
        "duplicate_accepted_input",
        prefix + ["accepted"],
        [*entry["accepted"], entry["accepted"][0]],
        "DUPLICATE_OR_AGGREGATOR_INPUT",
    )
    case(
        "input_event_order",
        prefix + ["accepted", 1, "position"],
        entry["accepted"][0]["position"],
        "INPUT_ORDER_MISMATCH",
    )
    case(
        "aggregation_policy",
        prefix + ["policy", "policy_hash"],
        changed_hex(entry["policy"]["policy_hash"]),
        "AGGREGATION_POLICY_MISMATCH",
    )
    case("publication_cid", prefix + ["cids", 0], entry["cids"][0] + "altered", "PUBLICATION_HASH_MISMATCH")
    case(
        "publication_signature",
        prefix + ["aggregation", "signature"],
        changed_signature(entry["aggregation"]["signature"]),
        "PUBLICATION_SIGNATURE_MISMATCH",
    )
    case("publication_authority", prefix + ["publisher_authorized"], False, "UNAUTHORIZED_PUBLICATION")
    case(
        "signed_output_hash",
        prefix + ["aggregation", "output_model_hash"],
        changed_hex(entry["aggregation"]["output_model_hash"]),
        "PUBLICATION_SIGNATURE_MISMATCH",
    )
    case("omitted_final_publication", ["rounds"], history["rounds"][:-1], "FINAL_MODEL_MISMATCH")
    for name, path, value, code in mutations:
        modified = copy.deepcopy(history)
        cursor = modified
        for path_component in path[:-1]:
            cursor = cursor[path_component]
        cursor[path[-1]] = value
        expect_rejection(
            result,
            name,
            lambda: audit_history(modified, policy, artifacts=artifacts),
            code,
            boundary="inner-history-validator-on-genuine-evidence-copy; outer-file-pin-bypassed",
            evidence_sha256=sha(json.dumps(modified, sort_keys=True).encode()),
        )
    for name in ("bundle", "signature", "key-bundle", "missing-artifact"):
        modified = copy.deepcopy(artifacts)
        n = str(entry["round"])
        if name == "missing-artifact":
            del modified[n]["bundle"]
        else:
            value = modified[n][name]
            modified[n][name] = bytes([value[0] ^ 1]) + value[1:]
        expect_rejection(
            result,
            "encrypted_" + name,
            lambda: audit_history(history, policy, artifacts=modified),
            "MISSING_ENCRYPTED_ARTIFACT" if name == "missing-artifact" else "OUTPUT_BUNDLE_HASH_MISMATCH",
            boundary="encrypted-original-publication-object-copy",
        )
    modified_raw = raw + b" "
    result.check("outer_export_pin_rejects_changed_bytes", sha(modified_raw) != policy["history_sha256"])
    result.check(
        "original_files_unchanged", all(sha(Path(p).read_bytes()) == h for p, h in source_hashes.items())
    )
    result.write("input-provenance.json", source_hashes)
    result.data["boundary"] = (
        "independent-execution-of-full-pinned-original-history-and-targeted-inner-validator-mutations"
    )
    result.data["limitations"] = positive["limitations"] + [
        "Original export digest and round range are external local pins; inner mutation tests bypass only the export digest, never replace trusted chain/domain policy.",
        "Historical enrollment quotes are not all reappraised; tensor arithmetic and plaintext model contents remain confidential.",
    ]


def inference(result, config):
    import os

    import cbor2

    from .archive_replay import read_archive, replay
    from .transparency_air_audit import audit_evidence
    from .transparency_audit import load_policy, verify_statement
    from .transparency_sello_audit import open_audit_context

    target = config.target
    archive, index = read_archive(target["archive_file"])
    policy_path = target["policy_file"]
    receiver = json.loads(Path(policy_path + ".receiver.json").read_text())
    policy = load_policy(
        policy_path,
        scitt_url=json.loads(archive["policy.json"])["scitt_url"],
        vita_repo=target["vita_repo"],
        require_owner=True,
    )
    original_hashes = {
        p: sha(Path(p).read_bytes())
        for p in (target["archive_file"], policy_path, policy_path + ".receiver.json")
    }
    positive = replay(
        target["archive_file"], policy_path, vita_repo=target["vita_repo"], owner=True, trust_log_time=True
    )
    result.check("original_ten_statements_verified", positive["statement_count"], 10)
    result.check("original_owner_exact_io_verified", positive["owner_checked"])
    result.write("inference-positive-audit.json", positive)
    records = [c for c in index["checks"] if c.get("name", "").startswith("scitt:")]
    contents = {}
    for record in records:
        raw = archive[record["transaction_id"] + ".cose"]
        payload, _ = verify_statement(raw, record, policy)
        contents[record["transaction_id"]] = payload
    # Exercise CCF inclusion and publisher signature directly, separately
    # from the external index's digest check. These are local crypto calls.
    import base64

    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from cwt import VerifyError
    from pycose.keys.cosekey import CoseKey
    from pycose.messages import Sign1Message
    from pyscitt.verify import StaticTrustStore, verify_transparent_statement

    selected = records[0]
    signed_tag = cbor2.loads(archive[selected["transaction_id"] + ".cose"])
    fields = list(signed_tag.value)
    original_signed = cbor2.dumps(cbor2.CBORTag(18, [fields[0], {}, fields[2], fields[3]]))
    keyset = cbor2.loads(base64.b64decode(policy["scitt_keys_cbor_base64"], validate=True))
    receipt_tag = cbor2.loads(fields[1][394][0])
    receipt_fields = list(receipt_tag.value)
    receipt_fields[3] = bytes([receipt_fields[3][0] ^ 1]) + receipt_fields[3][1:]
    changed_receipts = copy.deepcopy(fields[1])
    changed_receipts[394] = [cbor2.dumps(cbor2.CBORTag(18, receipt_fields))]
    changed_statement = cbor2.dumps(cbor2.CBORTag(18, [fields[0], changed_receipts, fields[2], fields[3]]))

    def invalid_inclusion():
        try:
            verify_transparent_statement(
                changed_statement, StaticTrustStore(cose_keys=keyset), original_signed
            )
        except VerifyError:
            raise EvidenceRejection("CCF_RECEIPT_SIGNATURE_REJECTED") from None

    expect_rejection(
        result,
        "scitt_inclusion_signature",
        invalid_inclusion,
        "CCF_RECEIPT_SIGNATURE_REJECTED",
        boundary="CCF-crypto-validator-on-original-statement-and-altered-receipt; outer-index-pin-bypassed",
        evidence_sha256=sha(changed_statement),
    )
    certificate_chain = cbor2.loads(fields[0])[33]
    cert = certificate_chain[0] if isinstance(certificate_chain, (list, tuple)) else certificate_chain
    public_key = (
        x509.load_der_x509_certificate(cert)
        .public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    )
    signature = bytes([fields[3][0] ^ 1]) + fields[3][1:]
    changed_publisher = cbor2.dumps(cbor2.CBORTag(18, [fields[0], {}, fields[2], signature]))

    def invalid_publisher():
        message = Sign1Message.decode(changed_publisher)
        message.key = CoseKey.from_pem_public_key(public_key.decode())
        if not message.verify_signature():
            raise EvidenceRejection("PUBLISHER_SIGNATURE_REJECTED")

    expect_rejection(
        result,
        "scitt_publisher_signature",
        invalid_publisher,
        "PUBLISHER_SIGNATURE_REJECTED",
        boundary="publisher-crypto-validator-on-genuine-signed-statement-copy; inclusion-bypassed",
        evidence_sha256=sha(changed_publisher),
    )
    air_record = next(c for c in records if c["evidence_type"] == "tee-inference-receipt")
    raw = contents[air_record["transaction_id"]]
    bundle = cbor2.loads(raw)
    now = positive["air"]["verification_time"]  # Verified pinned-log receipt, not AIR iat.
    if target.get("cross_session_substitution", False):
        # Each statement has already passed its pinned hash, signature, and
        # inclusion checks. Require two distinct original session payloads;
        # duplicated fixture bytes cannot establish cross-session coverage.
        from .transparency_air_audit import audit_session

        foreign = {
            sha(contents[c["transaction_id"]]): contents[c["transaction_id"]]
            for c in records
            if c["evidence_type"] == "attestation-session"
            and contents[c["transaction_id"]] != bundle[11]
        }
        result.check("distinct_genuine_foreign_session_controls", len(foreign), 2)
        seen_session_ids = set()
        for number, (fingerprint, session_raw) in enumerate(sorted(foreign.items()), 1):
            control = audit_session(
                session_raw, receiver, vita_repo=target["vita_repo"], verification_time=now
            )
            result.check(
                "foreign_session_control:" + str(number),
                control["session_id"] != bundle[12].hex()
                and control["session_id"] not in seen_session_ids,
            )
            seen_session_ids.add(control["session_id"])
            changed = copy.deepcopy(bundle)
            changed[11] = session_raw
            encoded = cbor2.dumps(changed, canonical=True)
            expect_rejection(
                result,
                "genuine_foreign_session:" + str(number),
                lambda: audit_evidence(
                    encoded, receiver, vita_repo=target["vita_repo"], verification_time=now
                ),
                "session-binding:SESSION_HASH_MISMATCH",
                boundary="individually-verified-original-session-substitution; outer-AIR-SCITT-pins-bypassed",
                evidence_sha256=sha(encoded),
            )
            result.observe("foreign-session-provenance", {
                "session_statement_payload_sha256": fingerprint,
                "original_air_session_sha256": sha(bundle[11]),
                "modified_bundle_sha256": sha(encoded),
            })
    boundary = "inner-AIR-validator-on-genuine-payload-copy; outer-SCITT-hash-and-inclusion-bypassed"
    cases = []

    def nested(name, field, inner, value, expected):
        changed = copy.deepcopy(bundle)
        decoded = cbor2.loads(changed[field])
        decoded[inner] = value
        changed[field] = cbor2.dumps(decoded, canonical=True)
        cases.append((name, changed, expected))

    request, response, manifest = (cbor2.loads(bundle[k]) for k in (2, 3, 9))
    nested(
        "request_id",
        2,
        2,
        bytes([request[2][0] ^ 1]) + request[2][1:],
        "request-response-binding:RESPONSE_REQUEST_MISMATCH",
    )
    nested(
        "request_manifest",
        2,
        3,
        bytes([request[3][0] ^ 1]) + request[3][1:],
        "request-response-binding:MANIFEST_HASH_MISMATCH",
    )
    nested(
        "response_request_hash",
        3,
        3,
        bytes([response[3][0] ^ 1]) + response[3][1:],
        "request-response-binding:RESPONSE_REQUEST_MISMATCH",
    )
    nested(
        "response_manifest",
        3,
        4,
        bytes([response[4][0] ^ 1]) + response[4][1:],
        "request-response-binding:MANIFEST_HASH_MISMATCH",
    )
    nested("model_version", 9, 3, manifest[3] + "-altered", "model-policy:FINALIZED_MODEL_MISMATCH")
    for name, key, expected in (
        ("session_hash", 12, "session-binding:SESSION_HASH_MISMATCH"),
        ("air_session_key", 5, "session-binding:AIR_SESSION_KEY_MISMATCH"),
        ("reportdata", 10, "air-reportdata:REPORTDATA_MISMATCH"),
    ):
        changed = copy.deepcopy(bundle)
        changed[key] = bytes([changed[key][0] ^ 1]) + changed[key][1:]
        cases.append((name, changed, expected))
    changed = copy.deepcopy(bundle)
    tagged = cbor2.loads(changed[4])
    values = list(tagged.value)
    values[3] = bytes([values[3][0] ^ 1]) + values[3][1:]
    changed[4] = cbor2.dumps(cbor2.CBORTag(tagged.tag, values), canonical=True)
    cases.append(("air_signature", changed, "air-signature:SIG_FAILED"))
    # A well-shaped response with modified inference numbers keeps its request
    # linkage. Only the signed AIR response-hash check should reject it.
    modified_numbers = bytes([response[5][0] ^ 1]) + response[5][1:]
    nested("prediction_bytes", 3, 5, modified_numbers, "air-signature:RESPONSE_HASH_MISMATCH")
    for name, changed, expected in cases:
        encoded = cbor2.dumps(changed, canonical=True)
        expect_rejection(
            result,
            name,
            lambda: audit_evidence(encoded, receiver, vita_repo=target["vita_repo"], verification_time=now),
            expected,
            boundary=boundary,
            evidence_sha256=sha(encoded),
        )
    # Ciphertext authentication is exercised with the real owner key in memory.
    # Never persist the decrypted authorization token or private I/O.
    context_record = next(c for c in records if c["evidence_type"] == "sello-verification-context")
    context_raw = contents[context_record["transaction_id"]]
    context = cbor2.loads(context_raw)
    result.data["owner_context_shape"] = {str(k): type(v).__name__ for k, v in context.items()}
    owner_key = bytes.fromhex(os.environ[policy["owner_key_env"]])
    receipt_hash = context[2].hex()
    opened = open_audit_context(context_raw, owner_key, receipt_hash, vita_repo=target["vita_repo"])
    result.check("original_owner_context_authenticated", isinstance(opened["action_input"], bytes))
    from .transparency_sello_audit import _modules

    _, sello, _ = _modules(target["vita_repo"])
    receipt_record = next(c for c in records if sha(contents[c["transaction_id"]]) == receipt_hash)
    receipt_raw = contents[receipt_record["transaction_id"]]
    receipt_tag = cbor2.loads(receipt_raw)
    receipt_fields = list(receipt_tag.value)
    receipt_headers = cbor2.loads(receipt_fields[0])
    token_ref = receipt_headers[-70001]
    receiver_key = bytes.fromhex(receiver["receiver_sello_public_key"])
    verifier = sello.SelloVerifier(owner_key, {"tee-inference": receiver_key}, log_urls=[policy["scitt_url"]])
    action = next(
        c["name"].split(":", 1)[1]
        for c in index["checks"]
        if c.get("name", "").startswith("sello:") and c["verification"].get("receipt_sha256") == receipt_hash
    )

    def exact_io(which):
        action_input, action_output = opened["action_input"], opened["action_output"]
        if which == "input":
            action_input += b" "
        else:
            action_output += b" "
        try:
            verifier.verify(
                receipt_raw,
                opened["authorization_token"],
                expected_service="tee-inference",
                expected_action=action,
                action_input=action_input,
                action_output=action_output,
            )
        except sello.ReceiptVerificationError as exc:
            if str(exc) == "receipt " + which + " hash does not match the exact " + (
                "request" if which == "input" else "response"
            ):
                raise EvidenceRejection("SELLO_" + which.upper() + "_HASH_MISMATCH") from None
            raise

    for which in ("input", "output"):
        expect_rejection(
            result,
            "owner_exact_" + which,
            lambda: exact_io(which),
            "SELLO_" + which.upper() + "_HASH_MISMATCH",
            boundary="owner-receipt-crypto-validator-with-real-authorized-context-in-memory",
        )
    receipt_fields[3] = bytes([receipt_fields[3][0] ^ 1]) + receipt_fields[3][1:]
    changed_sello = cbor2.dumps(cbor2.CBORTag(18, receipt_fields), canonical=True)

    def invalid_sello():
        try:
            sello.verify_receipt_signature(
                changed_sello, receiver_key, log_urls=[policy["scitt_url"]], token_ref=token_ref
            )
        except sello.ReceiptVerificationError as exc:
            if str(exc) == "receiver receipt signature is invalid":
                raise EvidenceRejection("SELLO_SIGNATURE_REJECTED") from None
            raise

    expect_rejection(
        result,
        "sello_receiver_signature",
        invalid_sello,
        "SELLO_SIGNATURE_REJECTED",
        boundary="receiver-signature-on-genuine-receipt-copy; outer-SCITT-index-bypassed",
        evidence_sha256=sha(changed_sello),
    )
    opened.clear()
    for name, key in (("owner_ciphertext", 4), ("owner_encapsulated_key", 3)):
        changed = copy.deepcopy(context)
        value = changed[key]
        if not isinstance(value, bytes) or not value:
            raise ValueError("expected owner ciphertext fields")
        changed[key] = bytes([value[0] ^ 1]) + value[1:]
        encoded = cbor2.dumps(changed, canonical=True)
        expect_rejection(
            result,
            name,
            lambda: open_audit_context(encoded, owner_key, receipt_hash, vita_repo=target["vita_repo"]),
            "owner-context:VERIFICATION_REJECTED",
            boundary="authenticated-owner-context-decryption-on-genuine-ciphertext-copy",
            evidence_sha256=sha(encoded),
        )
    # Preserve original independently pinned index hashes; this explicitly
    # exercises the outer archive pin, separately from inner cryptography.
    from .transparency_audit import AuditError

    for record in records:
        statement = archive[record["transaction_id"] + ".cose"]
        changed = statement[:-1] + bytes([statement[-1] ^ 1])
        try:
            verify_statement(changed, record, policy)
        except AuditError as exc:
            rejected = str(exc) == "transparent statement hash differs"
        else:
            rejected = False
        result.check(
            "scitt_original_pin:" + record["evidence_type"] + ":" + record["transaction_id"], rejected
        )
    result.check(
        "original_files_unchanged", all(sha(Path(p).read_bytes()) == h for p, h in original_hashes.items())
    )
    result.write("input-provenance.json", original_hashes)
    result.data["boundary"] = (
        "genuine-ten-statement-owner-archive-with-fresh-quote-appraisal-and-separate-inner-mutations"
    )
    result.data["limitations"] = positive["limitations"] + [
        "AIR and owner-ciphertext mutations bypass outer SCITT indexing deliberately to exercise inner protections; outer pin checks are separate.",
        "Public inspection cannot decrypt owner-only authorization and exact I/O; authorized owner key used only in auditor memory.",
    ]
    if target.get("cross_session_substitution", False):
        result.data["limitations"].append(
            "Cross-substitution uses two valid original sessions from the same archived workflow; it is neither a different-model substitution nor a live transport attack."
        )


def execute(config, output):
    config.validate()
    result = Results(Path(output), config)
    try:
        if config.scenario == "training-mutations":
            training(result, config)
        elif config.scenario == "inference-mutations":
            inference(result, config)
        else:
            from .score_history import execute_score_history

            execute_score_history(result, config)
        result.data["status"] = "PASS"
    except CheckFailed as exc:
        result.data["status"] = "FAIL"
        result.data["errors"].append(str(exc))
    except Exception as exc:
        result.data["status"] = "ERROR"
        result.data["errors"].append("experiment failed: " + type(exc).__name__)
    finally:
        result.save()
    return result.data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("results") / secrets.token_hex(16))
    parser.add_argument("--publish-artifacts", type=Path)
    args = parser.parse_args(argv)
    config = load(args.config)
    from .process import cancellation_signals

    with cancellation_signals():
        report = execute(config, args.output)
    if args.publish_artifacts:
        from .cli import publish

        publish(args.output, args.publish_artifacts)
    print(json.dumps({"status": report["status"], "run_id": report["run_id"]}))
    return 0 if report["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
