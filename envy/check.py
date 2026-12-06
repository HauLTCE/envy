"""Preflight environment checker with names-only diagnostics and zero value leakage."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping


def parse_env_file_keys(file_path: str | Path) -> set[str]:
    """Parse an env file into a set of non-empty variable NAMES only (values immediately discarded)."""
    raw = Path(file_path).read_text(encoding="utf-8")
    present: set[str] = set()
    for line in raw.splitlines():
        trimmed = line.strip()
        if not trimmed or trimmed.startswith("#"):
            continue
        if trimmed.startswith("export "):
            trimmed = trimmed[7:].strip()
        if "=" not in trimmed:
            continue
        key, val = trimmed.split("=", 1)
        key = key.strip()
        val = val.strip()
        if key and val not in ("", '""', "''"):
            present.add(key)
    return present


def check_environment(
    manifest: dict[str, Any],
    *,
    env: Mapping[str, str | None] | None = None,
    env_file: str | Path | None = None,
    lenient: bool = False,
    fail_on_dynamic: bool = False,
) -> dict[str, Any]:
    present_keys: set[str] = set()
    if env_file:
        present_keys.update(parse_env_file_keys(env_file))
    else:
        source = env if env is not None else os.environ
        for k, v in source.items():
            if v is not None and v != "":
                present_keys.add(k)

    missing_required: list[dict[str, Any]] = []
    missing_optional: list[dict[str, Any]] = []
    present: list[dict[str, Any]] = []

    for v in manifest.get("variables", []):
        ev = v.get("evidence", [])
        loc = f"{ev[0]['file']}:{ev[0]['line']}" if ev else "unknown"
        if v["name"] in present_keys:
            present.append({"name": v["name"], "required": v["required"]})
        elif v["required"]:
            missing_required.append({"name": v["name"], "location": loc, "type_hint": v.get("type_hint", "string")})
        else:
            missing_optional.append({"name": v["name"], "location": loc, "type_hint": v.get("type_hint", "string")})

    dyn_count = len(manifest.get("dynamic_reads", []))
    has_missing = len(missing_required) > 0
    has_dyn_fail = bool(fail_on_dynamic and dyn_count > 0)
    ok = (not has_dyn_fail) if lenient else (not has_missing and not has_dyn_fail)

    return {
        "ok": ok,
        "exitCode": 0 if ok else 1,
        "lenient": bool(lenient),
        "checked_total": len(manifest.get("variables", [])),
        "present_count": len(present),
        "missing_required": missing_required,
        "missing_optional": missing_optional,
        "dynamic_reads_count": dyn_count,
    }


def format_check_report(result: dict[str, Any]) -> str:
    lines: list[str] = []
    if not result["missing_required"]:
        lines.append(f"OK: all required environment variables are set ({result['present_count']}/{result['checked_total']} present).")
    else:
        prefix = "WARN (lenient)" if result["lenient"] else "MISSING"
        for item in result["missing_required"]:
            lines.append(f"{prefix}: {item['name']} ({item['location']})")
    if result["dynamic_reads_count"] > 0:
        lines.append(f"NOTE: {result['dynamic_reads_count']} dynamic read(s) cannot be checked statically.")
    return "\n".join(lines)
