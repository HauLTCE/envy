"""Configuration loader for envy.toml using Python 3.11+ stdlib tomllib."""

from __future__ import annotations

import copy
import tomllib
from pathlib import Path
from typing import Any

DEFAULT_CONFIG: dict[str, Any] = {
    "scan": {
        "languages": [],
        "adapters": [],
        "include": [],
        "exclude": [],
        "maxFileSizeBytes": 2 * 1024 * 1024,
    },
    "infer": {
        "required": "strict",
        "unknown": "warn",
    },
    "emit": {
        "target": "zod",
        "out": "",
    },
    "secrets": {
        "scan_literals": True,
        "allowlist": [],
    },
}


def parse_toml(source: str) -> dict[str, Any]:
    """Parse a TOML string into a dictionary."""
    return tomllib.loads(source)


def load_config(root_dir: str | Path, config_path: str | Path | None = None) -> dict[str, Any]:
    """Load envy.toml from root_dir if present and merge with defaults."""
    merged = copy.deepcopy(DEFAULT_CONFIG)
    path = Path(config_path).resolve() if config_path else Path(root_dir) / "envy.toml"
    if not path.is_file():
        return merged

    parsed = tomllib.loads(path.read_text(encoding="utf-8"))
    for section in ("scan", "infer", "emit", "secrets"):
        if isinstance(parsed.get(section), dict):
            merged[section].update(parsed[section])
    return merged
