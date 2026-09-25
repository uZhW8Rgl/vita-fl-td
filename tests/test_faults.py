"""Offline fault adapters: real local subprocesses, fake Docker/Phala only."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import vita_fl_td.faults as faults
from vita_fl_td.faults import (
    CommandFaultController,
    CommandUploadGate,
    DockerPauseController,
    FaultError,
    FaultState,
    PhalaFaultController,
    activated_fault,
    restore_pending,
)

LOCAL_ADAPTER = r"""
import json, pathlib, sys
path, action, target = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
state = json.loads(path.read_text())
if action == 'inspect':
    print(json.dumps({'state':state[target]}))
elif action in ('pause', 'resume', 'fail_after_pause'):
    state[target] = 'running' if action == 'resume' else 'paused'
    path.write_text(json.dumps(state))
    if action == 'fail_after_pause': sys.exit(7)
else: sys.exit(9)
"""

GATE_ADAPTER = r"""
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
payload = json.load(sys.stdin)
records = json.loads(path.read_text()) if path.exists() else []
records.append(payload)
path.write_text(json.dumps(records))
if payload['operation'] == 'arm':
    if len(sys.argv)>2 and sys.argv[2]=='wrong-count':
        print(json.dumps({'armed':True,'round':payload['round'],'allowed_clients':999}))
    else:
        print(json.dumps({'armed':True,'round':payload['round'],'allowed_clients':payload['allowed_clients']}))
else:
    print(json.dumps({'released':True}))
"""


class FaultTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.state_path = self.directory / "states.json"
        self.state_path.write_text(json.dumps({"worker-a": "running"}))
        self.journal = self.directory / "cleanup.json"

    def command(self, action):
        return [sys.executable, "-c", LOCAL_ADAPTER, str(self.state_path), action, "{target}"]

    def controller(self, pause="pause"):
        return CommandFaultController(
            self.command(pause),
            self.command("resume"),
            self.command("inspect"),
            target_allowlist=["worker-a"],
        )

    def test_context_restores_on_keyboard_interrupt_and_journal_is_private(self):
        controller = self.controller()
        with self.assertRaises(KeyboardInterrupt):
            with activated_fault(controller, "worker-a", self.journal):
                self.assertEqual(controller.inspect("worker-a"), FaultState.PAUSED)
                self.assertTrue(json.loads(self.journal.read_text())["pending"])
                self.assertEqual(self.journal.stat().st_mode & 0o777, 0o600)
                raise KeyboardInterrupt()
        self.assertEqual(controller.inspect("worker-a"), FaultState.RUNNING)
        self.assertFalse(restore_pending(controller, self.journal))

    def test_abrupt_process_exit_can_be_restored_by_fresh_controller(self):
        # A real process exits without finally: only the journal survives.
        code = """
import os, sys
sys.path.insert(0, sys.argv[1])
from vita_fl_td.faults import CommandFaultController, activated_fault
import json
commands = json.loads(sys.argv[2])
c = CommandFaultController(*commands, target_allowlist=['worker-a'])
with activated_fault(c, 'worker-a', sys.argv[3]):
    os._exit(23)
"""
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                code,
                str(Path(faults.__file__).parents[1]),
                json.dumps([self.command("pause"), self.command("resume"), self.command("inspect")]),
                str(self.journal),
            ],
            check=False,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 23, result.stderr)
        controller = self.controller()
        self.assertEqual(controller.inspect("worker-a"), FaultState.PAUSED)
        self.assertTrue(restore_pending(controller, self.journal))
        self.assertEqual(controller.inspect("worker-a"), FaultState.RUNNING)
        self.assertFalse(restore_pending(controller, self.journal))

    def test_partial_mutation_command_failure_still_restores(self):
        controller = self.controller(pause="fail_after_pause")
        with self.assertRaisesRegex(FaultError, "status 7"):
            with activated_fault(controller, "worker-a", self.journal):
                self.fail("Failed pause must not enter the scenario")
        self.assertEqual(controller.inspect("worker-a"), FaultState.RUNNING)
        # Failed activation can have a delayed external effect after an ambiguous
        # response; keep the record for an explicit later recheck even here.
        self.assertTrue(json.loads(self.journal.read_text())["pending"])
        self.assertTrue(restore_pending(controller, self.journal))

    def test_failed_cleanup_remains_pending_until_a_later_retry(self):
        controller = self.controller()
        actual_resume = controller.resume
        controller.resume = lambda target: (_ for _ in ()).throw(FaultError("offline"))
        with self.assertRaisesRegex(FaultError, "offline"):
            with activated_fault(controller, "worker-a", self.journal):
                pass
        self.assertTrue(json.loads(self.journal.read_text())["pending"])
        with self.assertRaisesRegex(FaultError, "Pending cleanup"):
            with activated_fault(controller, "worker-a", self.journal):
                pass
        controller.resume = actual_resume
        self.assertTrue(restore_pending(controller, self.journal))

    def test_preexisting_fault_is_not_unpaused_and_lock_prevents_overlapping_restore(self):
        controller = self.controller()
        controller.pause("worker-a")
        with self.assertRaisesRegex(FaultError, "initially running"):
            with activated_fault(controller, "worker-a", self.journal):
                pass
        self.assertEqual(controller.inspect("worker-a"), FaultState.PAUSED)
        controller.resume("worker-a")
        with activated_fault(controller, "worker-a", self.journal):
            with self.assertRaisesRegex(FaultError, "already in use"):
                restore_pending(controller, self.journal)

    def test_allowlist_and_target_validation_happen_before_external_commands(self):
        calls = []
        controller = DockerPauseController(["worker-a"], runner=lambda *a, **k: calls.append(a))
        with self.assertRaises(FaultError):
            controller.pause("worker-b")
        for target in ["--all", "worker-a;touch /tmp/x", "$(id)", "../../worker"]:
            with self.subTest(target=target), self.assertRaises(ValueError):
                controller.inspect(target)
        self.assertEqual(calls, [])
        with self.assertRaises(ValueError):
            CommandFaultController(
                "shell command",
                ["resume", "{target}"],
                ["inspect", "{target}"],
                target_allowlist=["worker-a"],
            )
        with self.assertRaises(ValueError):
            CommandFaultController(
                ["pause", "--target={target}"],
                ["resume", "{target}"],
                ["inspect", "{target}"],
                target_allowlist=["worker-a"],
            )

    def test_docker_uses_safe_argv_and_idempotent_pause_unpause(self):
        state = {"Running": True, "Paused": False, "Status": "running"}
        calls = []

        def runner(argv, **kwargs):
            self.assertIs(kwargs["shell"], False)
            self.assertEqual(argv[:3], ["docker", "--context", "test"])
            self.assertEqual(argv[-1], "worker-a")
            calls.append(argv[3])
            if argv[3] == "pause":
                state["Paused"] = True
            if argv[3] == "unpause":
                state["Paused"] = False
            return subprocess.CompletedProcess(argv, 0, json.dumps(state), "")

        controller = DockerPauseController(
            ["worker-a"], docker_argv=["docker", "--context", "test"], runner=runner
        )
        controller.pause("worker-a")
        controller.pause("worker-a")
        controller.resume("worker-a")
        controller.resume("worker-a")
        self.assertEqual(calls.count("pause"), 1)
        self.assertEqual(calls.count("unpause"), 1)

    def test_wrong_controller_or_corrupt_journal_never_mutates(self):
        self.journal.write_text(
            json.dumps(
                {"version": 1, "kind": "fault", "controller": "other", "pending": True, "target": "worker-a"}
            )
        )
        with self.assertRaisesRegex(FaultError, "another controller"):
            restore_pending(self.controller(), self.journal)
        self.assertEqual(self.controller().inspect("worker-a"), FaultState.RUNNING)
        self.journal.write_text("partial-json")
        with self.assertRaisesRegex(FaultError, "invalid JSON"):
            restore_pending(self.controller(), self.journal)

    def test_phala_verified_endpoints_poll_state_and_never_touch_unlisted_targets(self):
        state = "running"
        calls = []

        def request(method, path):
            nonlocal state
            calls.append((method, path))
            if method == "POST":
                state = "stopped" if path.endswith("/stop") else "running"
            return {"status": state}

        controller = PhalaFaultController("test-key", ["app_123"], request=request)
        with self.assertRaises(FaultError):
            controller.pause("app_other")
        self.assertEqual(calls, [])
        with activated_fault(controller, "app_123", self.journal):
            self.assertEqual(controller.inspect("app_123"), FaultState.STOPPED)
        self.assertEqual(
            [call for call in calls if call[0] == "POST"],
            [("POST", "/cvms/app_123/stop"), ("POST", "/cvms/app_123/start")],
        )
        self.assertTrue(all(path.endswith(("/state", "/stop", "/start")) for _, path in calls))
        self.assertNotIn("test-key", self.journal.read_text())

    def test_phala_transition_timeout_is_failure_not_success(self):
        controller = PhalaFaultController(
            "test-key",
            ["app_123"],
            request=lambda *args: {"status": "running"},
            transition_timeout=0.01,
            poll_interval=0.002,
        )
        with self.assertRaisesRegex(FaultError, "transition timeout"):
            controller.pause("app_123")
        for prefix in [
            "http://cloud.example/api",
            "https://key@cloud.example/api",
            "https://cloud.example/?key=x",
        ]:
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                PhalaFaultController("test-key", ["app_123"], api_prefix=prefix)

    def test_phala_async_acknowledgement_is_not_a_confirmed_state(self):
        states = ["running", "stopping", "stopped", "stopped", "starting", "running"]
        posts = []

        def request(method, path):
            if method == "GET":
                return {"status": states.pop(0)}
            posts.append(path)
            return {"status": "starting" if path.endswith("/start") else "stopping"}

        controller = PhalaFaultController("test-key", ["app_123"], request=request, poll_interval=0.001)
        controller.pause("app_123")
        controller.resume("app_123")
        self.assertEqual(states, [])
        self.assertEqual(posts, ["/cvms/app_123/stop", "/cvms/app_123/start"])

    def test_command_timeout_is_bounded_and_does_not_expose_arguments(self):
        def runner(*args, **kwargs):
            raise subprocess.TimeoutExpired(["secret"], 1)

        controller = CommandFaultController(
            ["pause", "{target}"],
            ["resume", "{target}"],
            ["inspect", "{target}"],
            target_allowlist=["worker-a"],
            runner=runner,
        )
        with self.assertRaises(FaultError) as caught:
            controller.inspect("worker-a")
        self.assertNotIn("secret", str(caught.exception))

    def test_gate_real_subprocess_receives_json_and_cleanup_survives_reconstruction(self):
        records = self.directory / "gate.json"
        argv = [sys.executable, "-c", GATE_ADAPTER, str(records)]
        context = {"clients": ["worker-a", "worker-b"], "chain_id": 31337}
        gate = CommandUploadGate(argv, argv, self.journal, context=context)
        gate.arm(round=2, allowed_clients=1)
        payloads = json.loads(records.read_text())
        self.assertEqual(
            payloads, [{"operation": "arm", "round": 2, "allowed_clients": 1, "context": context}]
        )
        self.assertTrue(json.loads(self.journal.read_text())["pending"])
        with self.assertRaisesRegex(FaultError, "cleanup is pending"):
            gate.arm(round=3, allowed_clients=0)
        recovered = CommandUploadGate(argv, argv, self.journal, context=context)
        self.assertTrue(recovered.cleanup())
        self.assertFalse(recovered.cleanup())
        self.assertEqual(json.loads(records.read_text())[-1]["operation"], "release")

    def test_gate_wrong_receipt_aborts_and_releases_partial_rules(self):
        records = self.directory / "gate.json"
        argv = [sys.executable, "-c", GATE_ADAPTER, str(records)]
        gate = CommandUploadGate([*argv, "wrong-count"], argv, self.journal)
        with self.assertRaisesRegex(FaultError, "did not confirm"):
            gate.arm(round=1, allowed_clients=0)
        self.assertEqual([item["operation"] for item in json.loads(records.read_text())], ["arm", "release"])
        self.assertFalse(json.loads(self.journal.read_text())["pending"])

    def test_gate_failed_arm_and_cleanup_leave_retryable_journal(self):
        calls = []
        fail = True

        def runner(argv, **kwargs):
            payload = json.loads(kwargs["input"])
            calls.append(payload["operation"])
            if fail:
                return subprocess.CompletedProcess(argv, 1, "", "")
            return subprocess.CompletedProcess(argv, 0, '{"released":true}', "")

        gate = CommandUploadGate(["arm"], ["release"], self.journal, runner=runner)
        with self.assertRaises(FaultError):
            gate.arm(1, 0)
        self.assertEqual(calls, ["arm", "release"])
        self.assertTrue(json.loads(self.journal.read_text())["pending"])
        fail = False
        self.assertTrue(gate.cleanup())

    def test_gate_context_manager_releases_on_scenario_exception(self):
        records = self.directory / "gate.json"
        argv = [sys.executable, "-c", GATE_ADAPTER, str(records)]
        with self.assertRaisesRegex(RuntimeError, "scenario"):
            with CommandUploadGate(argv, argv, self.journal) as gate:
                gate.arm(1, 0)
                raise RuntimeError("scenario")
        self.assertFalse(json.loads(self.journal.read_text())["pending"])


class ControlUploadGateTests(unittest.TestCase):
    def test_control_gate_journals_arm_and_can_restore_after_reconstruction(self):
        from unittest.mock import Mock

        from vita_fl_td.faults import ControlUploadGate

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "gate.json"
            control = Mock()
            control.config.control_url = "https://control.test"
            run_id = "a" * 32
            calls = []

            def request(method, endpoint, payload=None):
                calls.append((method, endpoint, payload))
                if method == "GET":
                    return {"run_id": run_id, "blocked_participants": ["worker"], "blocked_total": 3}
                self.assertTrue(json.loads(path.read_text())["pending"])
                return {
                    **payload,
                    "armed": True,
                    "active": True,
                    "released": payload["operation"] == "release",
                }

            control.request.side_effect = request
            gate = ControlUploadGate(control, path, run_id)
            gate.arm(1, 2)
            self.assertEqual(gate.status()["blocked_total"], 3)
            recovered = ControlUploadGate(control, path, run_id)
            self.assertTrue(recovered.cleanup())
            self.assertFalse(recovered.cleanup())
            self.assertEqual([x[2]["operation"] for x in calls if x[0] == "POST"], ["arm", "release"])

    def test_control_gate_rejects_wrong_generation_and_keeps_uncertain_arm_pending(self):
        from unittest.mock import Mock

        from vita_fl_td.faults import ControlUploadGate

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "gate.json"
            control = Mock()
            control.config.control_url = "https://control.test"
            run_id = "b" * 32
            control.request.side_effect = [
                {"armed": True, "active": True, "round": 1, "allowed_clients": 2, "run_id": "c" * 32},
                {"released": True, "run_id": run_id},
            ]
            gate = ControlUploadGate(control, path, run_id)
            with self.assertRaises(FaultError):
                gate.arm(1, 2)
            self.assertTrue(json.loads(path.read_text())["pending"])
            other = ControlUploadGate(control, path, "d" * 32)
            with self.assertRaises(FaultError):
                other.cleanup()


if __name__ == "__main__":
    unittest.main()
