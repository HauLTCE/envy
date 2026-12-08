"""Safe, deterministic project walker and multi-language scanner."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

from .config import load_config
from .ignore import DEFAULT_IGNORE_DIRS, glob_to_regex, is_forbidden_env_file, load_ignore_matcher
from .infer import infer_variables
from .languages import resolve_adapter
from .secrets import scan_literal_secrets

_logger = logging.getLogger(__name__)

ENVY_VERSION = "1.0.0"

BINARY_EXTENSIONS: frozenset[str] = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".svgz",
    ".mp3", ".mp4", ".wav", ".ogg", ".webm", ".mov", ".avi", ".flac",
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war", ".whl",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".exe", ".dll", ".so", ".dylib", ".o", ".a", ".pyc", ".pyo", ".class", ".wasm",
    ".sqlite", ".db", ".parquet", ".bin", ".dat", ".lockb",
})


def walk_project(
    root_dir: str | Path,
    *,
    include: list[str] | None = None,
    exclude: list[str] | None = None,
    max_file_size_bytes: int = 2 * 1024 * 1024,
) -> list[dict[str, str]]:
    resolved = Path(root_dir).resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Target path does not exist: {root_dir}")
    if not resolved.is_dir():
        raise NotADirectoryError(f"Target path is not a directory: {root_dir}")

    inc_res = [glob_to_regex(g) for g in (include or [])]
    exc_res = [glob_to_regex(g) for g in (exclude or [])]
    ignore_matcher = load_ignore_matcher(resolved, exclude or [])

    results: list[dict[str, str]] = []

    def visit(cur_dir: Path, rel_prefix: str) -> None:
        try:
            entries = sorted(os.scandir(cur_dir), key=lambda e: e.name)
        except OSError:
            return

        for entry in entries:
            name = entry.name
            if entry.is_symlink():
                continue
            rel_path = f"{rel_prefix}/{name}" if rel_prefix else name

            if entry.is_dir(follow_symlinks=False):
                if name in DEFAULT_IGNORE_DIRS or name.endswith(".egg-info"):
                    continue
                if ignore_matcher.ignores(rel_path, is_dir=True):
                    continue
                visit(Path(entry.path), rel_path)
                continue

            if not entry.is_file(follow_symlinks=False):
                continue

            if is_forbidden_env_file(name):
                continue
            if name in ("envy.manifest.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
                continue
            if ignore_matcher.ignores(rel_path, is_dir=False):
                continue
            if exc_res and any(r.search(rel_path) for r in exc_res):
                continue
            if inc_res and not any(r.search(rel_path) for r in inc_res):
                continue

            _, ext = os.path.splitext(name)
            if ext.lower() in BINARY_EXTENSIONS:
                continue

            try:
                size = entry.stat(follow_symlinks=False).st_size
                if size == 0 or size > max_file_size_bytes:
                    continue
                raw = Path(entry.path).read_bytes()
            except OSError:
                continue

            if b"\x00" in raw[:4096]:
                continue

            results.append({
                "relPath": rel_path,
                "absPath": entry.path,
                "content": raw.decode("utf-8", errors="ignore"),
            })

    visit(resolved, "")
    results.sort(key=lambda r: r["relPath"])
    return results


def scan_project(
    target_dir: str | Path,
    *,
    languages: list[str] | None = None,
    include: list[str] | None = None,
    exclude: list[str] | None = None,
    required_mode: str | None = None,
    scan_secrets: bool | None = None,
    config_path: str | Path | None = None,
    scanned_label: str | None = None,
) -> dict[str, Any]:
    resolved = Path(target_dir).resolve()
    cfg = load_config(resolved, config_path)

    inc = include if include else cfg["scan"]["include"]
    exc = exclude if exclude else cfg["scan"]["exclude"]
    lang_list = languages if languages else cfg["scan"]["languages"]
    allowed = set(lang_list) if lang_list else None
    req_mode = required_mode or cfg["infer"].get("required", "strict")
    do_secrets = scan_secrets if scan_secrets is not None else cfg["secrets"].get("scan_literals", True)
    allowlist = cfg["secrets"].get("allowlist", [])

    files = walk_project(
        resolved,
        include=inc,
        exclude=exc,
        max_file_size_bytes=cfg["scan"].get("maxFileSizeBytes", 2 * 1024 * 1024),
    )

    all_reads: list[dict[str, Any]] = []
    all_dynamic: list[dict[str, Any]] = []
    all_secrets: list[dict[str, Any]] = []
    detected_langs: set[str] = set()
    scanned_count = 0

    for fobj in files:
        adapter = resolve_adapter(fobj["relPath"], fobj["content"], allowed)
        if not adapter:
            continue

        scanned_count += 1
        detected_langs.add(adapter.id)
        try:
            reads, dyn = adapter.scan(fobj["content"], fobj["relPath"], adapter.id)
            all_reads.extend(reads)
            all_dynamic.extend(dyn)
        except (OSError, UnicodeError, ValueError, RuntimeError) as exc:
            _logger.debug("Skipping %s during adapter scan: %s", fobj.get("relPath"), exc)

        if do_secrets:
            all_secrets.extend(scan_literal_secrets(fobj["content"], fobj["relPath"], allowlist))

    variables = infer_variables(all_reads, required_mode=req_mode)

    seen_dyn: set[str] = set()
    dedup_dyn: list[dict[str, Any]] = []
    for d in all_dynamic:
        k = f"{d['file']}:{d['line']}:{d['expression']}"
        if k not in seen_dyn:
            seen_dyn.add(k)
            dedup_dyn.append(d)
    dedup_dyn.sort(key=lambda d: (d["file"], d["line"], d["expression"]))

    all_secrets.sort(key=lambda s: (s["file"], s["line"], s["kind"]))
    langs_sorted = sorted(detected_langs)

    return {
        "envy_version": ENVY_VERSION,
        "schema_version": 1,
        "scanned": scanned_label if scanned_label is not None else str(target_dir).replace("\\", "/"),
        "languages_detected": langs_sorted,
        "stats": {
            "files_scanned": scanned_count,
            "variables_total": len(variables),
            "variables_required": sum(1 for v in variables if v["required"]),
            "variables_optional": sum(1 for v in variables if not v["required"]),
            "dynamic_reads": len(dedup_dyn),
            "literal_secrets": len(all_secrets),
        },
        "variables": variables,
        "dynamic_reads": dedup_dyn,
        "literal_secrets": all_secrets,
        "coverage_note": "Static scan of recognized patterns — runtime-computed keys and external config layers may not appear.",
    }


def format_manifest(manifest: dict[str, Any]) -> str:
    return json.dumps(manifest, indent=2) + "\n"
