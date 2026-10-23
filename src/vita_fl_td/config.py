"""Explicit experiment configuration; credentials stay in environment variables."""

from __future__ import annotations

import json
import os
import re
import shutil
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from .tls import require_secure_url

SCENARIOS = (
    "normal",
    "early",
    "partial",
    "zero",
    "recovery",
    "configuration",
    "inference",
    "manipulation",
    "security",
)


def _mapping(value: Any, name: str) -> Mapping:
    if not isinstance(value, Mapping) or any(not isinstance(key, str) for key in value):
        raise ValueError(f"{name} must be a mapping with string keys")
    return value


def _positive(value: Any, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value < float("inf"):
        raise ValueError(f"{name} must be positive and finite")


def _env_name(value: Any, name: str) -> None:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value):
        raise ValueError(f"{name} must name an environment variable")


def _url(value: Any, name: str, *, https: bool = False, origin_only: bool = False) -> None:
    try:
        if not isinstance(value, str) or any(char.isspace() for char in value):
            raise ValueError
        parsed = urlsplit(value)
        require_secure_url(value)
        port = parsed.port
        if (
            parsed.scheme not in ({"https"} if https else {"http", "https"})
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or (origin_only and parsed.path not in {"", "/"})
            or port == 0
        ):
            raise ValueError
    except ValueError as exc:
        protocol = "HTTPS" if https else "HTTP(S)"
        scope = "origin-only " if origin_only else ""
        raise ValueError(
            f"{name} must be an {scope}{protocol} URL without credentials/query/fragment"
        ) from exc


def _digest(value: Any, name: str) -> None:
    # The agent accepts a digest alone or a complete image reference pinned by digest.
    if not isinstance(value, str) or not re.search(r"sha256:[0-9a-fA-F]{64}$", value.strip()):
        raise ValueError(f"{name} must end in sha256:<64 hexadecimal characters>")


def _target(value: Any, name: str) -> None:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}", value):
        raise ValueError(f"{name} must be a literal container/CVM identifier")


def _argv(value: Any, name: str, *, target_template: bool = False) -> None:
    if (
        not isinstance(value, list)
        or not value
        or any(not isinstance(part, str) or not part.strip() or "\0" in part for part in value)
    ):
        raise ValueError(f"{name} must be a nonempty argv list of nonempty strings")
    if target_template and (
        value[0] == "{target}"
        or value.count("{target}") != 1
        or any("{target}" in part and part != "{target}" for part in value)
    ):
        raise ValueError(
            f"{name} must contain exactly one standalone {{target}} argument after the executable"
        )


def _command_available(command: list[str], name: str, *, workdir: str | None = None) -> None:
    """Filesystem-only preflight: never run commands or import application code."""
    directory = Path(workdir) if workdir is not None else Path.cwd()
    if not directory.is_dir():
        raise ValueError(f"{name} workdir does not exist or is not a directory")
    executable = command[0]
    if os.path.dirname(executable):
        candidate = Path(executable)
        if not candidate.is_absolute():
            candidate = directory / candidate
        available = candidate.is_file() and os.access(candidate, os.X_OK)
    else:
        # Relative PATH entries are interpreted after subprocess changes cwd.
        path = os.pathsep.join(
            str(directory / entry) if not Path(entry).is_absolute() else entry
            for entry in os.environ.get("PATH", os.defpath).split(os.pathsep)
        )
        available = shutil.which(executable, path=path) is not None
    if not available:
        raise ValueError(f"{name} executable is missing or not executable: {executable!r}")


def _json_context(value: Any, name: str) -> None:
    _mapping(value, name)
    try:
        json.dumps(dict(value), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must contain finite JSON-compatible values") from exc


@dataclass
class Training:
    worker_count: int = 6
    client_limit: int = 5
    rounds: int = 5
    epoch: int = 1
    model_submission_deadline_ms: int = 45000

    def validate(self) -> None:
        for key, value in asdict(self).items():
            if type(value) is not int or value < 1:
                raise ValueError(f"training.{key} must be a positive integer")
        if not 2 <= self.worker_count <= 6:
            raise ValueError("VITA-FL currently supports 2..6 workers through its UI/control configuration")
        if self.client_limit >= self.worker_count:
            raise ValueError("client_limit must leave one worker for aggregation")
        if self.model_submission_deadline_ms > 604800000:
            raise ValueError("submission timeout exceeds the contract maximum of seven days")


@dataclass
class Config:
    scenario: str = "normal"
    control_url: str = "http://127.0.0.1:8091"
    rpc_url: str = "http://127.0.0.1:8545"
    gm_storage_address: str = ""
    admin_token_env: str = "CONTROL_ADMIN_TOKEN"
    training: Training = field(default_factory=Training)
    scenario_timeout_seconds: float = 1800
    poll_seconds: float = 1
    reset: bool = False
    allowed_clients: int = 2
    zero_observation_seconds: float = 10
    verify_inference: bool = True
    train_before_inference: bool = False
    verify_worker_participation: bool = False
    faults: dict[str, Any] = field(default_factory=dict)
    upload_gate: dict[str, Any] = field(default_factory=dict)
    inference: dict[str, Any] = field(default_factory=dict)
    context: dict[str, Any] = field(default_factory=dict)
    security: dict[str, Any] = field(default_factory=dict)

    def validate(self, *, live: bool = False) -> None:
        if self.scenario not in SCENARIOS:
            raise ValueError(f"unknown scenario {self.scenario!r}")
        if not isinstance(self.training, Training):
            raise ValueError("training must be a Training configuration")
        self.training.validate()
        for section in ("faults", "upload_gate", "inference", "security"):
            _mapping(getattr(self, section), section)
        _json_context(self.context, "context")
        _env_name(self.admin_token_env, "admin_token_env")
        for key in ("scenario_timeout_seconds", "poll_seconds", "zero_observation_seconds"):
            _positive(getattr(self, key), key)
        for key in ("reset", "verify_inference", "train_before_inference", "verify_worker_participation"):
            if type(getattr(self, key)) is not bool:
                raise ValueError(f"{key} must be boolean")
        if (
            type(self.allowed_clients) is not int
            or not 0 <= self.allowed_clients < self.training.worker_count
        ):
            raise ValueError("allowed_clients must be an integer below worker_count")
        if self.scenario == "partial" and not 0 < self.allowed_clients < self.training.client_limit:
            raise ValueError("partial requires 0 < allowed_clients < client_limit")
        if self.scenario == "early" and self.allowed_clients != self.training.client_limit:
            raise ValueError("early requires allowed_clients == client_limit")
        if self.scenario == "zero" and self.allowed_clients != 0:
            raise ValueError("zero requires allowed_clients: 0")
        if self.scenario in {"early", "partial", "zero"} and not self.upload_gate:
            raise ValueError("this scenario requires a configured pre-armed upload gate")
        if self.scenario == "recovery" and not self.faults:
            raise ValueError("recovery requires a configured worker fault adapter")
        self._validate_adapters(live=live)
        self._validate_inference(live=live)
        if self.security or self.scenario == "security":
            _argv(self.security.get("command"), "security.command")
            if "--scitt-development" in self.security["command"]:
                raise ValueError("security.command must use verified SCITT TLS; remove --scitt-development")
            if "timeout_seconds" in self.security:
                _positive(self.security["timeout_seconds"], "security.timeout_seconds")
            if live and self.scenario == "security":
                _command_available(self.security["command"], "security.command")
                if self.inference.get("mode") != "cloud-agent" or not self.inference.get(
                    "expected_image_digest"
                ):
                    raise ValueError("security requires independently pinned cloud-agent inference policy")
        if live:
            if self.scenario == "recovery" and self.faults.get("kind") == "phala":
                if not os.environ.get(self.faults.get("api_key_env", "PHALA_CLOUD_API_KEY"), "").strip():
                    raise ValueError("Phala recovery requires its configured API key environment variable")
            for name in ("control_url", "rpc_url"):
                _url(getattr(self, name), name)
            if self.scenario != "configuration" and (
                not isinstance(self.gm_storage_address, str)
                or not re.fullmatch(r"0x[0-9a-fA-F]{40}", self.gm_storage_address)
            ):
                raise ValueError("gm_storage_address must identify the deployed GMStorage contract")

    def _validate_adapters(self, *, live: bool) -> None:
        settings = self.faults
        if settings:
            minimum = settings.get("minimum_accepted_before_failure", 0)
            if type(minimum) is not int or not 0 <= minimum < self.training.client_limit:
                raise ValueError("faults.minimum_accepted_before_failure must be below the collection target")
            if "ephemeral_identity" in settings and type(settings["ephemeral_identity"]) is not bool:
                raise ValueError("faults.ephemeral_identity must be boolean")
            if (
                "verify_former_authority" in settings
                and type(settings["verify_former_authority"]) is not bool
            ):
                raise ValueError("faults.verify_former_authority must be boolean")
            kind = settings.get("kind")
            if not isinstance(kind, str) or kind not in {"phala", "docker", "command"}:
                raise ValueError("faults.kind must be phala, docker or command")
            for key in ("timeout", "transition_timeout", "poll_interval"):
                if key in settings:
                    _positive(settings[key], f"faults.{key}")
            if "target_allowlist" in settings:
                allowlist = settings["target_allowlist"]
                if not isinstance(allowlist, list) or not allowlist:
                    raise ValueError("faults.target_allowlist must be a nonempty list")
                for target in allowlist:
                    _target(target, "faults.target_allowlist entry")
            if kind in {"docker", "command"} or "targets" in settings:
                targets = _mapping(settings.get("targets"), "faults.targets")
                if not targets:
                    raise ValueError("faults.targets must explicitly map account addresses to targets")
                for account, target in targets.items():
                    if not re.fullmatch(r"0x[0-9a-f]{40}", account):
                        raise ValueError("faults.targets keys must be lowercase Ethereum account addresses")
                    _target(target, f"faults.targets[{account}]")
            commands = []
            if kind == "command":
                for key in ("pause_argv", "resume_argv", "inspect_argv"):
                    _argv(settings.get(key), f"faults.{key}", target_template=True)
                    commands.append((settings[key], f"faults.{key}"))
            elif kind == "docker":
                command = settings.get("docker_argv", ["docker"])
                _argv(command, "faults.docker_argv")
                commands.append((command, "faults.docker_argv"))
            else:
                _env_name(settings.get("api_key_env", "PHALA_CLOUD_API_KEY"), "faults.api_key_env")
                if "api_prefix" in settings:
                    _url(settings["api_prefix"], "faults.api_prefix", https=True)
                if "api_version" in settings and (
                    not isinstance(settings["api_version"], str)
                    or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", settings["api_version"])
                ):
                    raise ValueError("faults.api_version must be YYYY-MM-DD")
            if live and self.scenario == "recovery":
                for command, name in commands:
                    _command_available(command, name)

        settings = self.upload_gate
        if settings:
            kind = settings.get("kind", "command")
            if kind not in {"command", "control"}:
                raise ValueError("upload_gate.kind must be command or control")
            if kind == "command":
                for key in ("gate_argv", "release_argv"):
                    _argv(settings.get(key), f"upload_gate.{key}")
            if "timeout" in settings:
                _positive(settings["timeout"], "upload_gate.timeout")
            _json_context(settings.get("context", {}), "upload_gate.context")
            if live and kind == "command" and self.scenario in {"early", "partial", "zero", "recovery"}:
                for key in ("gate_argv", "release_argv"):
                    _command_available(settings[key], f"upload_gate.{key}")

    def _validate_inference(self, *, live: bool) -> None:
        settings = self.inference
        needed = self.scenario != "configuration" and (
            self.verify_inference or self.scenario in {"inference", "manipulation"}
        )
        if "command" in settings:
            _argv(settings["command"], "inference.command")
            if "--scitt-development" in settings["command"]:
                raise ValueError("inference.command must use verified SCITT TLS; remove --scitt-development")
        elif live and needed:
            raise ValueError(
                "verified inference requires inference.command; choose the cloud-agent or local-verifier bridge"
            )
        mode = settings.get("mode", "local-verifier")
        if mode not in ("local-verifier", "cloud-agent"):
            raise ValueError("inference.mode must be local-verifier or cloud-agent")
        if settings.get("index") is not None and (
            type(settings["index"]) is not int or settings["index"] < 0
        ):
            raise ValueError("inference.index must be a nonnegative integer or null")
        if mode == "cloud-agent":
            if settings.get("index") is not None:
                raise ValueError("cloud-agent uses the deployed agent's random sample; omit inference.index")
            if not settings.get("expected_image_digest"):
                raise ValueError("cloud-agent requires inference.expected_image_digest as independent policy")
        if "transparency_audit" in settings and type(settings["transparency_audit"]) is not bool:
            raise ValueError("inference.transparency_audit must be boolean")
        if settings.get("transparency_audit") and mode != "cloud-agent":
            raise ValueError("independent transparency audit requires cloud-agent mode")
        if "require_dcap" in settings and type(settings["require_dcap"]) is not bool:
            raise ValueError("inference.require_dcap must be boolean")
        for key in ("timeout", "timeout_seconds"):
            if key in settings:
                _positive(settings[key], f"inference.{key}")
        workdir = settings.get("workdir")
        if workdir is not None and (not isinstance(workdir, str) or not workdir.strip() or "\0" in workdir):
            raise ValueError("inference.workdir must be a nonempty directory path")
        digest, endpoint = settings.get("expected_image_digest"), settings.get("endpoint")
        if digest not in (None, ""):
            _digest(digest, "inference.expected_image_digest")
        if endpoint not in (None, ""):
            _url(endpoint, "inference.endpoint", https=True, origin_only=True)
        if live and needed:
            _command_available(settings["command"], "inference.command", workdir=workdir)
            # The genuine agent has a pinned local image default and registry
            # endpoint discovery. Missing redundant YAML is therefore valid.
            if not digest and "TEE_INFERENCE_IMAGE_DIGEST" in os.environ:
                _digest(os.environ["TEE_INFERENCE_IMAGE_DIGEST"], "TEE_INFERENCE_IMAGE_DIGEST")
            if not endpoint and os.environ.get("TEE_INFERENCE_URL"):
                _url(os.environ["TEE_INFERENCE_URL"], "TEE_INFERENCE_URL", https=True, origin_only=True)


def load_config(path: Path, overrides: dict[str, Any] | None = None) -> Config:
    raw = yaml.safe_load(path.read_text())
    _mapping(raw, "configuration")
    # Only top-level endpoint/identity values expand the environment. Secrets
    # are looked up at the call site, never copied into experiment metadata.
    for key in ("control_url", "rpc_url", "gm_storage_address"):
        if key in raw:
            if not isinstance(raw[key], str):
                raise ValueError(f"{key} must be a string")
            raw[key] = os.path.expandvars(raw[key])
    for section in ("faults", "upload_gate", "inference", "context", "training"):
        if section in raw:
            _mapping(raw[section], section)
    inference = raw.get("inference", {})
    for key in ("endpoint", "expected_image_digest"):
        if key in inference:
            if inference[key] is not None and not isinstance(inference[key], str):
                raise ValueError(f"inference.{key} must be a string or null")
            if inference[key] is not None:
                inference[key] = os.path.expandvars(inference[key])
    training = dict(raw.pop("training", {}))
    for key, value in (overrides or {}).items():
        if value is None:
            continue
        if key in Training.__dataclass_fields__:
            training[key] = value
        else:
            raw[key] = value
    unknown = set(raw) - set(Config.__dataclass_fields__)
    unknown_training = set(training) - set(Training.__dataclass_fields__)
    if unknown or unknown_training:
        names = sorted(unknown | {"training." + key for key in unknown_training})
        raise ValueError(f"unknown configuration fields: {names}")
    config = Config(training=Training(**training), **raw)
    config.validate()
    return config
