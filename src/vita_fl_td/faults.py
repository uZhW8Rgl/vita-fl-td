"""External, explicitly allowlisted faults; no production-code instrumentation.

Docker PAUSED freezes processes. Phala STOPPED is a hard CVM power stop and
RUNNING means the provider reports running, not that the application is ready.
Command adapters are trusted installation configuration, always executed as argv
without a shell. Commands must finish within their timeout and be idempotent.

The journal records restoration intent *before* mutation. Context exit also
handles KeyboardInterrupt; SIGKILL/power loss requires explicit restore_pending
or CommandUploadGate.cleanup on restart. A failed cleanup stays pending.

Phala API verified against the existing vita-fl clients (X-API-Key and version
2026-01-21) and the official SDK sources, retrieved 2026-09-25:
https://github.com/Phala-Network/phala-cloud/blob/main/js/src/actions/cvms/stop_cvm.ts
https://github.com/Phala-Network/phala-cloud/blob/main/js/src/actions/cvms/start_cvm.ts
https://github.com/Phala-Network/phala-cloud/blob/main/js/src/actions/cvms/get_cvm_state.ts
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import math
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from contextlib import contextmanager
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence


class FaultError(RuntimeError):
    """A fault or its cleanup could not be verified; do not claim success."""


class FaultState(str, Enum):
    RUNNING = "running"
    PAUSED = "paused"
    STOPPED = "stopped"
    STARTING = "starting"
    STOPPING = "stopping"
    UNKNOWN = "unknown"


def _positive(value: float, name: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError(f"{name} must be finite and positive")
    return value


def _target(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}", value):
        raise ValueError("Target must be a literal container/CVM identifier, never an option or expression")
    return value


def _argv(value: Sequence[str], *, template: bool = False) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not value:
        raise ValueError("Command must be a nonempty argv sequence, not shell text")
    result = tuple(value)
    if any(not isinstance(part, str) or not part or "\0" in part for part in result):
        raise ValueError("Command arguments must be nonempty strings without NUL")
    if template:
        if result[0] == "{target}" or result.count("{target}") != 1:
            raise ValueError(
                "Command must contain exactly one standalone {target} argument after its executable"
            )
        if any("{target}" in part and part != "{target}" for part in result):
            raise ValueError("Embedded target substitution is not supported")
    return result


def _identity(kind: str, configuration: Any) -> str:
    encoded = json.dumps(configuration, sort_keys=True, separators=(",", ":")).encode()
    return kind + ":" + hashlib.sha256(encoded).hexdigest()


def _run(argv: Sequence[str], timeout: float, runner: Callable[..., Any], *, payload: Any = None) -> str:
    try:
        result = runner(
            list(argv),
            input=json.dumps(payload) if payload is not None else None,
            capture_output=True,
            text=True,
            shell=False,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        # Do not echo potentially sensitive configured argv/stdout/stderr.
        raise FaultError("Fault adapter command failed or exceeded its timeout") from exc
    if result.returncode:
        raise FaultError(f"Fault adapter command exited with status {result.returncode}")
    return result.stdout


def _object(raw: str) -> dict[str, Any]:
    try:
        value = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise FaultError("Adapter returned invalid JSON") from exc
    if not isinstance(value, dict):
        raise FaultError("Adapter must return a JSON object")
    return value


class FaultController(ABC):
    """pause/resume are verified synchronous transitions, inspect is read-only."""

    def __init__(self, target_allowlist: Iterable[str]) -> None:
        if isinstance(target_allowlist, str):
            raise ValueError("target_allowlist must be a collection of exact identifiers")
        self.target_allowlist = frozenset(_target(item) for item in target_allowlist)
        if not self.target_allowlist:
            raise ValueError("An explicit nonempty target allowlist is required")

    def _allowed(self, target: str) -> str:
        _target(target)
        if target not in self.target_allowlist:
            raise FaultError("Target is not explicitly allowlisted")
        return target

    @property
    @abstractmethod
    def identity(self) -> str: ...

    @abstractmethod
    def inspect(self, target: str) -> FaultState: ...

    @abstractmethod
    def pause(self, target: str) -> None: ...

    @abstractmethod
    def resume(self, target: str) -> None: ...


class DockerPauseController(FaultController):
    """Targets are exact container names/IDs, resolved from services by the caller.

    Supply docker_argv=('docker','--context','isolated-test') to select a daemon.
    The caller must prevent concurrent container replacement during a scenario.
    """

    def __init__(
        self,
        target_allowlist: Iterable[str],
        *,
        docker_argv: Sequence[str] = ("docker",),
        timeout: float = 30,
        runner: Callable[..., Any] = subprocess.run,
    ) -> None:
        super().__init__(target_allowlist)
        self.docker_argv = _argv(docker_argv)
        self.timeout, self.runner = _positive(timeout, "timeout"), runner

    @property
    def identity(self) -> str:
        return _identity("docker-pause", self.docker_argv)

    def inspect(self, target: str) -> FaultState:
        target = self._allowed(target)
        state = _object(
            _run(
                (*self.docker_argv, "inspect", "--type", "container", "--format", "{{json .State}}", target),
                self.timeout,
                self.runner,
            )
        )
        if state.get("Paused") is True:
            return FaultState.PAUSED
        if state.get("Restarting") is True:
            return FaultState.STARTING
        if state.get("Running") is True:
            return FaultState.RUNNING
        if state.get("Status") in {"exited", "dead", "created"}:
            return FaultState.STOPPED
        return FaultState.UNKNOWN

    def _change(self, target: str, action: str, source: FaultState, destination: FaultState) -> None:
        state = self.inspect(target)
        if state == destination:
            return
        if state != source:
            raise FaultError(f"Cannot {action} container in state {state.value}")
        _run((*self.docker_argv, action, target), self.timeout, self.runner)
        if self.inspect(target) != destination:
            raise FaultError(f"Docker did not confirm {destination.value}")

    def pause(self, target: str) -> None:
        self._change(target, "pause", FaultState.RUNNING, FaultState.PAUSED)

    def resume(self, target: str) -> None:
        self._change(target, "unpause", FaultState.PAUSED, FaultState.RUNNING)


class CommandFaultController(FaultController):
    """Trusted argv templates replace exactly one standalone {target} argument.

    inspect_argv must print {"state":"running|paused|stopped|starting|stopping|unknown"}.
    pause/resume commands must return only after their transition is observable.
    Use paused_state=FaultState.STOPPED for a stop/start installation adapter.
    """

    def __init__(
        self,
        pause_argv: Sequence[str],
        resume_argv: Sequence[str],
        inspect_argv: Sequence[str],
        *,
        target_allowlist: Iterable[str],
        paused_state: FaultState = FaultState.PAUSED,
        timeout: float = 30,
        runner: Callable[..., Any] = subprocess.run,
    ) -> None:
        super().__init__(target_allowlist)
        self.pause_argv, self.resume_argv, self.inspect_argv = (
            _argv(command, template=True) for command in (pause_argv, resume_argv, inspect_argv)
        )
        if not isinstance(paused_state, FaultState) or paused_state not in {
            FaultState.PAUSED,
            FaultState.STOPPED,
        }:
            raise ValueError("paused_state must be FaultState.PAUSED or FaultState.STOPPED")
        self.paused_state = paused_state
        self.timeout, self.runner = _positive(timeout, "timeout"), runner

    @property
    def identity(self) -> str:
        return _identity(
            "command", [self.pause_argv, self.resume_argv, self.inspect_argv, self.paused_state.value]
        )

    def _command(self, argv: Sequence[str], target: str) -> str:
        self._allowed(target)
        return _run([target if part == "{target}" else part for part in argv], self.timeout, self.runner)

    def inspect(self, target: str) -> FaultState:
        try:
            return FaultState(_object(self._command(self.inspect_argv, target)).get("state"))
        except ValueError:
            return FaultState.UNKNOWN

    def _change(self, target: str, argv: Sequence[str], source: FaultState, destination: FaultState) -> None:
        state = self.inspect(target)
        if state == destination:
            return
        if state != source:
            raise FaultError(f"Refusing transition from {state.value}")
        self._command(argv, target)
        if self.inspect(target) != destination:
            raise FaultError(f"Command did not confirm {destination.value}")

    def pause(self, target: str) -> None:
        self._change(target, self.pause_argv, FaultState.RUNNING, self.paused_state)

    def resume(self, target: str) -> None:
        self._change(target, self.resume_argv, self.paused_state, FaultState.RUNNING)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: Any, msg: Any, headers: Any, newurl: Any) -> None:
        return None


class PhalaFaultController(FaultController):
    """Verified official stop/start API, restricted to exact allowlisted CVM IDs.

    Targets use the provider identifier verbatim (e.g. app_<hex>, not a silently
    normalized bare app hash). Discovered app IDs require explicit allowlisting.
    request(method,path)->dict is injectable for offline tests; no call is made
    at construction. Polling confirms provider state, never application readiness.
    """

    def __init__(
        self,
        api_key: str,
        target_allowlist: Iterable[str],
        *,
        api_prefix: str = "https://cloud-api.phala.com/api/v1",
        api_version: str = "2026-01-21",
        timeout: float = 30,
        transition_timeout: float = 180,
        poll_interval: float = 1,
        request: Callable[[str, str], Mapping[str, Any]] | None = None,
        wait_for_control_plane: bool | None = None,
    ) -> None:
        super().__init__(target_allowlist)
        parsed = urllib.parse.urlsplit(api_prefix)
        if (
            parsed.scheme != "https"
            or not parsed.netloc
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("Phala API prefix must be an HTTPS URL without credentials/query/fragment")
        if not isinstance(api_key, str) or not api_key.strip() or any(c in api_key for c in "\r\n"):
            raise ValueError("A nonempty Phala API key is required")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", api_version):
            raise ValueError("Phala API version must be YYYY-MM-DD")
        self.api_prefix, self.api_version, self._api_key = api_prefix.rstrip("/"), api_version, api_key
        self.timeout = _positive(timeout, "timeout")
        self.transition_timeout = _positive(transition_timeout, "transition_timeout")
        self.poll_interval = _positive(poll_interval, "poll_interval")
        self._request = request or self._http_request
        self._wait_for_control_plane = (
            request is None if wait_for_control_plane is None else wait_for_control_plane
        )

    @property
    def identity(self) -> str:
        return _identity("phala-stop", [self.api_prefix, self.api_version])

    def _http_request(self, method: str, path: str) -> Mapping[str, Any]:
        request = urllib.request.Request(
            self.api_prefix + path,
            method=method,
            headers={
                "X-API-Key": self._api_key,
                "X-Phala-Version": self.api_version,
                "Accept": "application/json",
                "User-Agent": "vita-fl-td/1",
            },
        )
        try:
            with urllib.request.build_opener(_NoRedirect()).open(request, timeout=self.timeout) as response:
                raw = response.read().decode("utf-8")
        except (urllib.error.URLError, OSError, UnicodeError) as exc:
            raise FaultError("Phala lifecycle API request failed") from exc
        return _object(raw)

    def inspect(self, target: str) -> FaultState:
        self._allowed(target)
        result = self._request("GET", f"/cvms/{urllib.parse.quote(target, safe='')}/state")
        if not isinstance(result, Mapping):
            raise FaultError("Phala state response is not an object")
        state = result.get("status")
        if not isinstance(state, str):
            return FaultState.UNKNOWN
        return {
            "running": FaultState.RUNNING,
            "stopped": FaultState.STOPPED,
            "starting": FaultState.STARTING,
            "stopping": FaultState.STOPPING,
        }.get(state, FaultState.UNKNOWN)

    def _wait(self, target: str, expected: FaultState) -> None:
        deadline = time.monotonic() + self.transition_timeout
        while True:
            if self.inspect(target) == expected:
                metadata = (
                    self._request("GET", f"/cvms/{urllib.parse.quote(target, safe='')}")
                    if self._wait_for_control_plane
                    else None
                )
                if metadata is None or (
                    metadata.get("in_progress") is False and metadata.get("status") == expected.value
                ):
                    return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FaultError(f"Phala did not reach {expected.value} before the transition timeout")
            time.sleep(min(self.poll_interval, remaining))

    def pause(self, target: str) -> None:
        state = self.inspect(target)
        if state == FaultState.STOPPED:
            if self._wait_for_control_plane:
                self._wait(target, FaultState.STOPPED)
            return
        if state == FaultState.STOPPING:
            self._wait(target, FaultState.STOPPED)
            return
        if state != FaultState.RUNNING:
            raise FaultError(f"Cannot stop CVM in state {state.value}")
        if self._wait_for_control_plane:
            self._wait(target, FaultState.RUNNING)
        self._request("POST", f"/cvms/{urllib.parse.quote(target, safe='')}/stop")
        self._wait(target, FaultState.STOPPED)

    def resume(self, target: str) -> None:
        state = self.inspect(target)
        if state == FaultState.RUNNING:
            if self._wait_for_control_plane:
                self._wait(target, FaultState.RUNNING)
            return
        if state == FaultState.STARTING:
            self._wait(target, FaultState.RUNNING)
            return
        if state == FaultState.STOPPING:
            self._wait(target, FaultState.STOPPED)
        elif state != FaultState.STOPPED:
            raise FaultError(f"Cannot start CVM in state {state.value}")
        if self._wait_for_control_plane:
            self._wait(target, FaultState.STOPPED)
        self._request("POST", f"/cvms/{urllib.parse.quote(target, safe='')}/start")
        self._wait(target, FaultState.RUNNING)


class _Journal:
    """Atomic private JSON records plus a separate advisory lock (Linux)."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    @contextmanager
    def locked(self) -> Iterator[None]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(str(self.path) + ".lock", flags, 0o600)
        try:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise FaultError("Cleanup journal is already in use") from exc
            yield
        finally:
            os.close(descriptor)

    def read(self) -> dict[str, Any] | None:
        try:
            if self.path.is_symlink():
                raise FaultError("Cleanup journal must not be a symlink")
            record = _object(self.path.read_text())
        except FileNotFoundError:
            return None
        if (
            type(record.get("version")) is not int
            or record["version"] != 1
            or not isinstance(record.get("pending"), bool)
        ):
            raise FaultError("Unsupported or malformed cleanup journal")
        return record

    def write(self, record: dict[str, Any]) -> None:
        descriptor, temporary = tempfile.mkstemp(prefix=self.path.name + ".", dir=self.path.parent)
        try:
            with os.fdopen(descriptor, "w") as stream:
                json.dump(record, stream, sort_keys=True)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            directory = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)


def _restore(
    controller: FaultController, journal: _Journal, record: dict[str, Any], *, keep_pending: bool = False
) -> bool:
    if record.get("kind") != "fault" or record.get("controller") != controller.identity:
        raise FaultError("Cleanup journal belongs to another controller")
    target = record.get("target")
    controller._allowed(target)
    if not record["pending"]:
        return False
    journal.write({**record, "phase": "restoring"})
    controller.resume(target)
    if controller.inspect(target) != FaultState.RUNNING:
        raise FaultError("Cleanup could not confirm the original running state")
    journal.write(
        {
            **record,
            "pending": keep_pending,
            "phase": "activation-failed-restore-recheck" if keep_pending else "restored",
        }
    )
    return True


def restore_pending(controller: FaultController, journal_path: str | Path) -> bool:
    """Restore an interrupted activation; return False when no cleanup is needed."""
    journal = _Journal(journal_path)
    with journal.locked():
        record = journal.read()
        return _restore(controller, journal, record) if record is not None else False


@contextmanager
def activated_fault(
    controller: FaultController, target: str, journal_path: str | Path
) -> Iterator[FaultController]:
    """Only alter RUNNING targets; a preexisting fault is refused and unchanged.

    A failed activation remains pending even after an immediate cleanup attempt:
    an external operation with a lost response may still complete later. Explicit
    restore_pending is required after the provider operation has settled.
    """
    journal = _Journal(journal_path)
    with journal.locked():
        previous = journal.read()
        if previous is not None and previous["pending"]:
            raise FaultError("Pending cleanup must be restored before another activation")
        if controller.inspect(target) != FaultState.RUNNING:
            raise FaultError("Fault activation requires an initially running target")
        record = {
            "version": 1,
            "kind": "fault",
            "controller": controller.identity,
            "target": target,
            "pending": True,
            "phase": "activating",
        }
        journal.write(record)
        activation_confirmed = False
        try:
            controller.pause(target)
            activation_confirmed = True
            journal.write({**record, "phase": "active"})
            yield controller
        finally:
            _restore(controller, journal, record, keep_pending=not activation_confirmed)


class CommandUploadGate:
    """Installation-specific external upload gate, NOT a built-in network rule.

    arm MUST be invoked before training starts. The trusted command must isolate
    model-upload traffic without preventing participant registration and must
    wait until its rule/proxy is effective. For TLS, use distinguishable source
    endpoints (e.g. worker network namespaces); a generic encrypted shared cloud
    ingress cannot reliably filter client identities or HTTP paths. That setup
    requires a suitable external adapter; pausing a worker is not upload gating.

    stdin JSON: {operation, round, allowed_clients, context}. Arm stdout MUST be
    {"armed":true,"round":N,"allowed_clients":M}; release stdout must contain
    {"released":true}. These receipts confirm adapter execution only. The
    scenario must check the actual closedInputCount and reject races/mismatches.
    Release must be idempotent even when arm failed halfway or never completed.
    """

    def __init__(
        self,
        gate_argv: Sequence[str],
        release_argv: Sequence[str],
        journal_path: str | Path,
        *,
        context: Mapping[str, Any] | None = None,
        timeout: float = 30,
        runner: Callable[..., Any] = subprocess.run,
    ) -> None:
        self.gate_argv, self.release_argv = _argv(gate_argv), _argv(release_argv)
        self.journal = _Journal(journal_path)
        # Copy/validate before any external mutation; context is persisted, so no secrets.
        self.context = json.loads(json.dumps(dict(context or {}), allow_nan=False))
        self.timeout, self.runner = _positive(timeout, "timeout"), runner
        self.identity = _identity("upload-gate", [self.gate_argv, self.release_argv, self.context])

    def arm(self, round: int, allowed_clients: int) -> None:
        if isinstance(round, bool) or not isinstance(round, int) or round < 1:
            raise ValueError("round must be a positive integer")
        if isinstance(allowed_clients, bool) or not isinstance(allowed_clients, int) or allowed_clients < 0:
            raise ValueError("allowed_clients must be a nonnegative integer")
        with self.journal.locked():
            previous = self.journal.read()
            if previous is not None and previous["pending"]:
                raise FaultError("Upload gate cleanup is pending; release it first")
            record = {
                "version": 1,
                "kind": "upload-gate",
                "controller": self.identity,
                "pending": True,
                "phase": "arming",
                "round": round,
                "allowed_clients": allowed_clients,
                "context": self.context,
            }
            self.journal.write(record)
            try:
                reply = _object(
                    _run(self.gate_argv, self.timeout, self.runner, payload=self._payload(record, "arm"))
                )
                if (
                    reply.get("armed") is not True
                    or type(reply.get("round")) is not int
                    or reply["round"] != round
                    or type(reply.get("allowed_clients")) is not int
                    or reply["allowed_clients"] != allowed_clients
                ):
                    raise FaultError("Upload adapter did not confirm the requested round and client count")
                self.journal.write({**record, "phase": "armed"})
            except BaseException:
                self._release(record)
                raise

    @staticmethod
    def _payload(record: Mapping[str, Any], operation: str) -> dict[str, Any]:
        return {
            "operation": operation,
            "round": record["round"],
            "allowed_clients": record["allowed_clients"],
            "context": record["context"],
        }

    def _release(self, record: dict[str, Any]) -> bool:
        if record.get("kind") != "upload-gate" or record.get("controller") != self.identity:
            raise FaultError("Cleanup journal belongs to another upload gate")
        if not record["pending"]:
            return False
        self.journal.write({**record, "phase": "releasing"})
        reply = _object(
            _run(self.release_argv, self.timeout, self.runner, payload=self._payload(record, "release"))
        )
        if reply.get("released") is not True:
            raise FaultError("Upload adapter did not confirm release")
        self.journal.write({**record, "pending": False, "phase": "released"})
        return True

    def release(self) -> bool:
        """Also works from a new process with the same configuration and journal."""
        with self.journal.locked():
            record = self.journal.read()
            return self._release(record) if record is not None else False

    cleanup = release

    def __enter__(self) -> CommandUploadGate:
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.release()


class ControlUploadGate:
    """Cooperative SUT evaluation gate, explicitly enabled by its administrator.

    This is an authenticated receiver hook, not transparent network filtering.
    Public decisions are read-only; status counters derive from signed receiver
    telemetry. The journal permits cleanup after process interruption.
    """

    path = "/api/evaluation/upload-gate"

    def __init__(self, control, journal_path: str | Path, run_id: str) -> None:
        if not isinstance(run_id, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{32,128}", run_id):
            raise ValueError("run_id must be a fresh 32-128 character identifier")
        self.control, self.run_id, self.journal = control, run_id, _Journal(journal_path)
        url = getattr(getattr(control, "config", None), "control_url", "configured-control")
        self.identity = _identity("control-upload-gate", [url, run_id])

    def arm(self, round: int, allowed_clients: int) -> None:
        if type(round) is not int or round != 1 or type(allowed_clients) is not int or allowed_clients < 0:
            raise ValueError("control upload gate requires round 1 and a nonnegative client count")
        with self.journal.locked():
            previous = self.journal.read()
            if previous is not None and previous["pending"]:
                raise FaultError("Upload gate cleanup is pending")
            record = {
                "version": 1,
                "kind": "control-upload-gate",
                "controller": self.identity,
                "run_id": self.run_id,
                "round": round,
                "allowed_clients": allowed_clients,
                "pending": True,
                "phase": "arming",
            }
            self.journal.write(record)
            try:
                reply = self.control.request(
                    "POST",
                    self.path,
                    {
                        "operation": "arm",
                        "run_id": self.run_id,
                        "round": round,
                        "allowed_clients": allowed_clients,
                    },
                )
                if (
                    not isinstance(reply, dict)
                    or reply.get("armed") is not True
                    or reply.get("active") is not True
                    or reply.get("run_id") != self.run_id
                    or type(reply.get("round")) is not int
                    or reply["round"] != round
                    or type(reply.get("allowed_clients")) is not int
                    or reply["allowed_clients"] != allowed_clients
                ):
                    raise FaultError("Control API did not confirm the requested upload gate")
                self.journal.write({**record, "phase": "armed"})
            except BaseException:
                # A lost arm response can still complete later; keep explicit
                # cleanup pending even if an immediate release succeeds.
                self._release(record, keep_pending=True)
                raise

    def status(self) -> dict[str, Any]:
        reply = self.control.request("GET", self.path)
        if not isinstance(reply, dict) or reply.get("run_id") != self.run_id:
            raise FaultError("Upload gate status belongs to another run")
        return reply

    def _release(self, record: dict[str, Any], *, keep_pending: bool = False) -> bool:
        if record.get("kind") != "control-upload-gate" or record.get("controller") != self.identity:
            raise FaultError("Cleanup journal belongs to another control upload gate")
        if not record["pending"]:
            return False
        self.journal.write({**record, "phase": "releasing"})
        reply = self.control.request("POST", self.path, {"operation": "release", "run_id": self.run_id})
        if (
            not isinstance(reply, dict)
            or reply.get("released") is not True
            or reply.get("run_id") != self.run_id
        ):
            raise FaultError("Control API did not confirm upload gate release")
        self.journal.write({**record, "pending": keep_pending, "phase": "released"})
        return True

    def release(self) -> bool:
        with self.journal.locked():
            record = self.journal.read()
            return self._release(record) if record is not None else False

    cleanup = release
