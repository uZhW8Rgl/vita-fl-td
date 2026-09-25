"""A new CLI process can restore the exact persisted cooperative gate."""

from vita_fl_td.cli import recover
from vita_fl_td.config import Config
from vita_fl_td.faults import ControlUploadGate


def test_recover_releases_control_gate_with_fresh_budget(tmp_path, monkeypatch):
    config = Config(upload_gate={"kind": "control", "timeout": 12})
    calls = []

    class API:
        def __init__(self, config, budget):
            self.config, self.budget = config, budget

        def request(self, method, path, payload):
            assert 0 < self.budget.remaining() <= 12
            calls.append(payload["operation"])
            return {
                "run_id": payload["run_id"],
                "round": 1,
                "allowed_clients": 0,
                "active": payload["operation"] == "arm",
                "armed": True,
                "released": payload["operation"] == "release",
            }

        def close(self):
            calls.append("close")

    from vita_fl_td.clients import Budget

    gate = ControlUploadGate(API(config, Budget(12)), tmp_path / "upload-gate.json", "a" * 32)
    gate.arm(1, 0)
    monkeypatch.setattr("vita_fl_td.clients.Control", API)
    recover(config, tmp_path)
    recover(config, tmp_path)
    assert calls == ["arm", "release", "close", "close"]
