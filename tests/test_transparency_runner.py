"""The scenario must not pass when its independently required audit is absent."""

import copy
from types import SimpleNamespace

import pytest

from vita_fl_td.results import CheckFailed
from vita_fl_td.runner import Runner


def complete_audit():
    names = [f"scitt:record:{n}" for n in range(10)] + ["air-tdx"]
    names += [f"{kind}:tool-{n}" for kind in ("session", "sello") for n in range(3)]
    return {
        "status": "PASS",
        "ok": True,
        "checks": [{"name": n, "status": "PASS", "passed": True} for n in names],
    }


def runner():
    value = object.__new__(Runner)
    value.config = SimpleNamespace(inference={"transparency_audit": True})
    value.results = SimpleNamespace(data={}, check=lambda name, value, expected=True: None)

    # Use the production assertion behavior without initializing any network client.
    def check(name, value, expected=True):
        if value != expected:
            raise CheckFailed(name)

    value.results.check = check
    return value


def test_complete_audit_is_attached_to_result():
    value = runner()
    audit = complete_audit()
    value.record_transparency_audit({"transparency_audit": audit})
    assert value.results.data["transparency_audit"] == audit


@pytest.mark.parametrize(
    "defect", ["missing", "failed", "false-ok", "missing-proof", "duplicate", "partial-owner"]
)
def test_required_audit_cannot_be_silently_skipped(defect):
    audit = copy.deepcopy(complete_audit())
    if defect == "missing":
        audit = None
    elif defect == "failed":
        audit["status"] = "ERROR"
    elif defect == "false-ok":
        audit["ok"] = False
    elif defect == "missing-proof":
        audit["checks"].pop(0)
    elif defect == "duplicate":
        audit["checks"][-1]["name"] = audit["checks"][-2]["name"]
    else:
        audit["checks"][-1].update(status="SKIP", passed=False)
    with pytest.raises(CheckFailed):
        runner().record_transparency_audit({"transparency_audit": audit})
