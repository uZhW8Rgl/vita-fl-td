"""The auditor pins the exact export, including historical authority metadata."""

import hashlib
import json
from pathlib import Path

from test_training_audit import REG, valid_history

from vita_fl_td import training_export
from vita_fl_td.audit_cli import AuditConfig, execute


def prepare(tmp_path, monkeypatch):
    history, _, artifacts = valid_history()
    # Public test CIDs must be safe URL path segments. They are still synthetic.
    # The signed publication already binds these exact fixture strings.
    monkeypatch.setattr(training_export, "export_history", lambda _: history)
    root = tmp_path / "export"
    by_cid = dict(
        zip(history["rounds"][0]["cids"], (artifacts["1"][k] for k in ("bundle", "signature", "key-bundle")))
    )
    training_export.export(
        None, root, expected_chain_id=31337, expected_registry=REG, fetch=by_cid.__getitem__
    )
    config = AuditConfig(
        "training-audit",
        str(root / "training-policy.json"),
        history_file=str(root / "training-history.json"),
        artifact_directory=str(root / "artifacts"),
    )
    return config


def test_exported_history_and_ciphertexts_replay_in_a_separate_audit_run(tmp_path, monkeypatch):
    config = prepare(tmp_path, monkeypatch)
    result = execute(config, tmp_path / "audit")
    assert result["status"] == "PASS"
    report = json.loads((tmp_path / "audit" / "training-audit.json").read_text())
    assert report["checks"][0]["encrypted_artifacts_verified"] is True


def test_offline_authority_metadata_cannot_be_altered_under_pinned_export(tmp_path, monkeypatch):
    config = prepare(tmp_path, monkeypatch)
    history_path = Path(config.history_file)
    value = json.loads(history_path.read_text())
    value["rounds"][0]["publisher_authorized"] = False
    history_path.write_text(json.dumps(value))
    assert execute(config, tmp_path / "audit")["status"] == "ERROR"


def test_changed_ciphertext_is_detected_even_with_unchanged_history_pin(tmp_path, monkeypatch):
    config = prepare(tmp_path, monkeypatch)
    root = Path(config.artifact_directory)
    (root / "round-1-bundle.bin").write_bytes(b"substituted ciphertext")
    assert execute(config, tmp_path / "audit")["status"] == "ERROR"
    assert (
        json.loads(Path(config.policy_file).read_text())["history_sha256"]
        == hashlib.sha256(Path(config.history_file).read_bytes()).hexdigest()
    )
