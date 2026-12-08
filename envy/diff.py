"""Manifest, directory, and Git-ref diff engine."""

from __future__ import annotations

import io
import json
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from .scan import scan_project


def diff_manifests(base_manifest: dict[str, Any], head_manifest: dict[str, Any]) -> dict[str, Any]:
    base_vars = {v["name"]: v for v in base_manifest.get("variables", [])}
    head_vars = {v["name"]: v for v in head_manifest.get("variables", [])}

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    became_required: list[dict[str, Any]] = []
    became_optional: list[dict[str, Any]] = []
    type_changed: list[dict[str, Any]] = []

    for name in sorted(set(base_vars) | set(head_vars)):
        b = base_vars.get(name)
        h = head_vars.get(name)
        if not b and h:
            ev = h.get("evidence", [])
            loc = f"{ev[0]['file']}:{ev[0]['line']}" if ev else "unknown"
            added.append({"name": name, "required": h["required"], "type_hint": h.get("type_hint", "string"), "location": loc})
        elif b and not h:
            ev = b.get("evidence", [])
            loc = f"{ev[0]['file']}:{ev[0]['line']}" if ev else "unknown"
            removed.append({"name": name, "required": b["required"], "type_hint": b.get("type_hint", "string"), "location": loc})
        elif b and h:
            ev = h.get("evidence", [])
            loc = f"{ev[0]['file']}:{ev[0]['line']}" if ev else "unknown"
            if not b["required"] and h["required"]:
                became_required.append({"name": name, "location": loc})
            elif b["required"] and not h["required"]:
                became_optional.append({"name": name, "location": loc})
            if b.get("type_hint") != h.get("type_hint"):
                type_changed.append({"name": name, "from": b.get("type_hint"), "to": h.get("type_hint"), "location": loc})

    dyn_delta = len(head_manifest.get("dynamic_reads", [])) - len(base_manifest.get("dynamic_reads", []))
    sec_delta = len(head_manifest.get("literal_secrets", [])) - len(base_manifest.get("literal_secrets", []))

    has_changes = bool(added or removed or became_required or became_optional or type_changed or dyn_delta != 0 or sec_delta != 0)
    has_breaking = bool(any(v["required"] for v in added) or became_required or sec_delta > 0)

    return {
        "has_changes": has_changes,
        "has_breaking_changes": has_breaking,
        "added": added,
        "removed": removed,
        "became_required": became_required,
        "became_optional": became_optional,
        "type_changed": type_changed,
        "dynamic_reads_delta": dyn_delta,
        "literal_secrets_delta": sec_delta,
    }


def _safe_extract_tar(tf: tarfile.TarFile, dest: Path) -> None:
    """Extract a tar archive safely, blocking path traversal and link escapes."""
    if hasattr(tarfile, "data_filter"):
        tf.extractall(dest, filter="data")
        return
    dest_resolved = dest.resolve()
    safe_members: list[tarfile.TarInfo] = []
    for member in tf.getmembers():
        if member.issym() or member.islnk() or member.isdev():
            continue
        target_path = (dest_resolved / member.name).resolve()
        try:
            target_path.relative_to(dest_resolved)
        except ValueError as exc:
            raise ValueError(f"Unsafe tar member path: {member.name}") from exc
        safe_members.append(member)
    tf.extractall(dest, members=safe_members)  # noqa: S202


def resolve_manifest_input(target: str, repo_dir: str | Path | None = None) -> dict[str, Any]:
    p = Path(target)
    if p.is_file():
        return json.loads(p.read_text(encoding="utf-8"))
    if p.is_dir():
        return scan_project(p)

    with tempfile.TemporaryDirectory(prefix="envy-git-") as tmp:
        res = subprocess.run(
            ["git", "archive", "--format=tar", target],
            cwd=str(repo_dir or Path.cwd()),
            capture_output=True,
            check=True,
        )
        with tarfile.open(fileobj=io.BytesIO(res.stdout), mode="r:") as tf:
            _safe_extract_tar(tf, Path(tmp))
        return scan_project(tmp, scanned_label=target)


def format_diff_report(diff: dict[str, Any]) -> str:
    if not diff["has_changes"]:
        return "No configuration surface changes detected."
    lines: list[str] = []
    for v in diff["added"]:
        lines.append(f"+{v['name']} ({'required' if v['required'] else 'optional'}, {v['type_hint']}, {v['location']})")
    for v in diff["removed"]:
        lines.append(f"-{v['name']} (was {'required' if v['required'] else 'optional'}, {v['location']})")
    for v in diff["became_required"]:
        lines.append(f"!{v['name']} became required ({v['location']})")
    for v in diff["became_optional"]:
        lines.append(f"~{v['name']} became optional ({v['location']})")
    for v in diff["type_changed"]:
        lines.append(f"~{v['name']} type changed: {v['from']} -> {v['to']} ({v['location']})")
    if diff["dynamic_reads_delta"] != 0:
        sign = "+" if diff["dynamic_reads_delta"] > 0 else ""
        lines.append(f"~dynamic reads: {sign}{diff['dynamic_reads_delta']}")
    if diff["literal_secrets_delta"] != 0:
        sign = "+" if diff["literal_secrets_delta"] > 0 else ""
        lines.append(f"!literal secrets: {sign}{diff['literal_secrets_delta']}")
    return "\n".join(lines)
