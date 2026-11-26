"""Keep Chapter 7 campaign scratch files outside the checkout."""

from __future__ import annotations

import os
from pathlib import Path


def work_directory() -> Path:
    configured = os.environ.get("CHAPTER7_TMPDIR")
    directory = Path(configured).expanduser() if configured else Path.home() / "tmp" / "chapter7"
    directory = directory.resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    return directory


def temporary_environment(directory: str | Path | None = None) -> dict[str, str]:
    root = work_directory()
    return {
        "TMPDIR": str(directory or root),
        "npm_config_cache": str(root / "npm"),
        "NODE_COMPILE_CACHE": str(root / "node-compile-cache"),
    }
