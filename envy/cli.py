"""Zero-dependency Python CLI for envy (installable via pip / pipx)."""

from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from .check import check_environment, format_check_report
from .diff import diff_manifests, format_diff_report, resolve_manifest_input
from .emit import SUPPORTED_EMIT_TARGETS, emit_code, format_env_example
from .languages import list_languages
from .scan import ENVY_VERSION, format_manifest, scan_project, walk_project

HELP_TEXT = f"""envy v{ENVY_VERSION} — Undocumented Config Detective

Usage:
  envy scan [dir] [options]        Scan a project and write .env.example + envy.manifest.json
  envy check [dir] [options]       Preflight check required env var names (never prints values)
  envy emit [dir] [options]        Emit typed config code (--zod, --pydantic, --go, --csharp, --rust, --ts, --java, --json-schema)
  envy diff <base> [head] [opts]   Compare two manifests, directories, or git refs (e.g. main..HEAD)
  envy watch [dir] [options]       Watch project files and report live config drift
  envy init [dir] [options]        Create an envy.toml tailored to detected languages
  envy languages [options]         List all supported coding languages and environments

Common options:
  --json                           Emit machine-readable JSON output
  --force                          Allow overwriting existing output files
  --lang <id1,id2>                 Restrict scan to specific language/environment IDs
  --include <glob>                 Include only matching paths (repeatable)
  --exclude <glob>                 Exclude matching paths (repeatable)
  --lenient                        Treat conflicts as optional / warn instead of failing check
  --no-secrets                     Skip hardcoded literal secret scanning
  -h, --help                       Show help
  -v, --version                    Show version"""


def init_project(target_dir: str | Path, *, force: bool = False) -> dict[str, Any]:
    resolved = Path(target_dir).resolve()
    config_path = resolved / "envy.toml"
    if config_path.exists() and not force:
        raise FileExistsError(f"Refusing to overwrite existing {config_path} without --force")

    manifest = scan_project(resolved)
    langs = manifest.get("languages_detected", [])
    emit_target, emit_out = "zod", "src/env.schema.ts"
    if "python" in langs and "typescript" not in langs and "javascript" not in langs:
        emit_target, emit_out = "pydantic", "env_settings.py"
    elif "go" in langs and "typescript" not in langs:
        emit_target, emit_out = "go", "config/env_config.go"
    elif "rust" in langs and "typescript" not in langs:
        emit_target, emit_out = "rust", "src/env_config.rs"
    elif "csharp" in langs and "typescript" not in langs:
        emit_target, emit_out = "csharp", "EnvOptions.cs"
    elif "java" in langs and "typescript" not in langs:
        emit_target, emit_out = "java", "EnvConfig.java"

    langs_toml = "[" + ", ".join(json.dumps(l) for l in langs) + "]"
    content = "\n".join([
        "# envy configuration — https://github.com/HauLTCE/envy",
        "",
        "[scan]",
        "# Detected languages/environments (leave empty [] to auto-detect all 148 supported environments)",
        f"languages = {langs_toml}",
        "include = []",
        "exclude = []",
        "",
        "[infer]",
        'required = "strict"   # "strict" | "lenient"',
        'unknown = "warn"      # "warn" | "fail" | "ignore"',
        "",
        "[emit]",
        f"target = {json.dumps(emit_target)}",
        f"out = {json.dumps(emit_out)}",
        "",
        "[secrets]",
        "scan_literals = true",
        "allowlist = []",
        "",
    ])
    config_path.write_text(content, encoding="utf-8")
    return {
        "configPath": str(config_path),
        "languagesDetected": langs,
        "variablesFound": manifest["stats"]["variables_total"],
        "emitTarget": emit_target,
    }


class ProjectWatcher:
    """Cross-platform zero-dependency polling watcher with debounce and clean shutdown."""

    def __init__(
        self,
        target_dir: str | Path,
        *,
        interval_ms: int = 150,
        scan_kwargs: dict[str, Any] | None = None,
        on_initial: Callable[[dict[str, Any]], None] | None = None,
        on_change: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._root = Path(target_dir).resolve()
        self._interval = max(0.05, interval_ms / 1000.0)
        self._scan_kwargs = scan_kwargs or {}
        self._on_change = on_change
        self._stop_event = threading.Event()
        self._last_manifest = scan_project(self._root, **self._scan_kwargs)
        self._snapshot = self._take_snapshot()
        if on_initial:
            on_initial(self._last_manifest)
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _take_snapshot(self) -> dict[str, tuple[int, int, int]]:
        snap: dict[str, tuple[int, int, int]] = {}
        for f in walk_project(self._root):
            try:
                st = Path(f["absPath"]).stat()
                snap[f["relPath"]] = (st.st_mtime_ns, st.st_size, hash(f["content"]))
            except OSError:
                pass
        return snap

    def _loop(self) -> None:
        settle = min(self._interval / 2.0, 0.03)
        while not self._stop_event.wait(self._interval):
            cur = self._take_snapshot()
            if cur == self._snapshot:
                continue
            # Debounce: wait briefly so in-progress truncate/write syscalls finish
            # before scanning (prevents mid-write races on macOS/Windows).
            while not self._stop_event.wait(settle):
                settled = self._take_snapshot()
                if settled == cur:
                    break
                cur = settled
            if self._stop_event.is_set() or cur == self._snapshot:
                continue
            changed = sorted(k for k in set(cur) | set(self._snapshot) if cur.get(k) != self._snapshot.get(k))
            self._snapshot = cur
            next_manifest = scan_project(self._root, **self._scan_kwargs)
            diff = diff_manifests(self._last_manifest, next_manifest)
            self._last_manifest = next_manifest
            if self._on_change:
                self._on_change({
                    "manifest": next_manifest,
                    "diff": diff,
                    "triggerFile": changed[0] if changed else "",
                })

    def get_last_manifest(self) -> dict[str, Any]:
        return self._last_manifest

    def close(self) -> None:
        self._stop_event.set()
        self._thread.join(timeout=1.0)


def watch_project(
    target_dir: str | Path,
    *,
    debounce_ms: int = 150,
    scan_kwargs: dict[str, Any] | None = None,
    on_initial: Callable[[dict[str, Any]], None] | None = None,
    on_change: Callable[[dict[str, Any]], None] | None = None,
) -> ProjectWatcher:
    return ProjectWatcher(
        target_dir,
        interval_ms=debounce_ms,
        scan_kwargs=scan_kwargs,
        on_initial=on_initial,
        on_change=on_change,
    )


def _parse_args(argv: list[str]) -> tuple[list[str], dict[str, Any], dict[str, list[str]]]:
    positionals: list[str] = []
    flags: dict[str, Any] = {}
    multi: dict[str, list[str]] = {"include": [], "exclude": [], "lang": []}
    value_flags = {
        "out", "out-example", "out-manifest", "manifest", "env-file",
        "target", "lang", "include", "exclude", "category", "debounce", "config",
    }

    def assign(k: str, v: Any) -> None:
        if k in ("include", "exclude"):
            multi[k].append(str(v))
        elif k == "lang":
            multi["lang"].extend(s.strip() for s in str(v).split(",") if s.strip())
        else:
            flags[k] = v

    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--":
            positionals.extend(argv[i + 1:])
            break
        if arg.startswith("--"):
            if "=" in arg:
                k, v = arg[2:].split("=", 1)
                assign(k, v)
            else:
                k = arg[2:]
                if k in value_flags and i + 1 < len(argv) and not argv[i + 1].startswith("-"):
                    assign(k, argv[i + 1])
                    i += 1
                else:
                    flags[k] = True
        elif arg.startswith("-") and len(arg) > 1:
            for ch in arg[1:]:
                if ch == "h":
                    flags["help"] = True
                elif ch == "v":
                    flags["version"] = True
                elif ch == "f":
                    flags["force"] = True
                else:
                    flags[ch] = True
        else:
            positionals.append(arg)
        i += 1

    return positionals, flags, multi


def _safe_write(path_str: str | Path, content: str, force: bool) -> None:
    p = Path(path_str).resolve()
    if p.exists() and not force:
        raise FileExistsError(f'Refusing to overwrite existing file "{path_str}" without --force')
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


def _resolve_emit_target(flags: dict[str, Any]) -> str:
    if isinstance(flags.get("target"), str):
        return flags["target"]
    for t in SUPPORTED_EMIT_TARGETS:
        if flags.get(t):
            return t
    if flags.get("ts"):
        return "typescript"
    if flags.get("cs") or flags.get("dotnet"):
        return "csharp"
    if flags.get("rs"):
        return "rust"
    if flags.get("example"):
        return "dotenv"
    return "zod"


def run_cli(
    argv: list[str],
    *,
    stdout: Callable[[str], None] | None = None,
    stderr: Callable[[str], None] | None = None,
    env: Mapping[str, str | None] | None = None,
) -> int:
    out = stdout or print
    err = stderr or (lambda s: print(s, file=sys.stderr))

    positionals, flags, multi = _parse_args(argv)
    if flags.get("version"):
        out(f"envy {ENVY_VERSION}")
        return 0
    if flags.get("help") or not positionals:
        out(HELP_TEXT)
        return 0

    cmd = positionals[0]
    try:
        if cmd == "languages":
            langs = list_languages(category=flags["category"] if isinstance(flags.get("category"), str) else None)
            if flags.get("json"):
                out(json.dumps(langs, indent=2))
                return 0
            out(f"Supported coding languages & environments ({len(langs)}):")
            for l in langs:
                pats = ", ".join([*l["extensions"], *l["filenames"]]) or "path/content"
                out(f"  {l['id']:<22} {l['category']:<14} {l['name']} ({pats})")
            return 0

        if cmd == "scan":
            target = positionals[1] if len(positionals) > 1 else "."
            manifest = scan_project(
                target,
                languages=multi["lang"],
                include=multi["include"],
                exclude=multi["exclude"],
                required_mode="lenient" if flags.get("lenient") else "strict",
                scan_secrets=not bool(flags.get("no-secrets")),
                config_path=flags["config"] if isinstance(flags.get("config"), str) else None,
            )
            m_json = format_manifest(manifest)
            example = format_env_example(manifest)

            if flags.get("stdout") or flags.get("dry-run"):
                out((m_json if flags.get("json") else example).rstrip("\n"))
            else:
                out_m = flags["out-manifest"] if isinstance(flags.get("out-manifest"), str) else str(Path(target) / "envy.manifest.json")
                out_e = flags["out-example"] if isinstance(flags.get("out-example"), str) else str(Path(target) / ".env.example")
                _safe_write(out_m, m_json, bool(flags.get("force")))
                _safe_write(out_e, example, bool(flags.get("force")))
                if flags.get("json"):
                    out(m_json.rstrip("\n"))
                else:
                    st = manifest["stats"]
                    out(f"Scanned {st['files_scanned']} file(s) across {len(manifest['languages_detected'])} language(s)/environment(s).")
                    out(f"  -> {out_e} ({st['variables_total']} vars: {st['variables_required']} required, {st['variables_optional']} optional)")
                    out(f"  -> {out_m}")
                    if st["dynamic_reads"] > 0:
                        out(f"  -> {st['dynamic_reads']} dynamic read(s) reported (not guessed)")
                    if st["literal_secrets"] > 0:
                        out(f"  -> WARNING: {st['literal_secrets']} literal secret(s) detected (hashed in manifest)")

            if flags.get("fail-on-secrets") and manifest["stats"]["literal_secrets"] > 0:
                return 1
            if flags.get("fail-on-dynamic") and manifest["stats"]["dynamic_reads"] > 0:
                return 1
            return 0

        if cmd == "check":
            target = positionals[1] if len(positionals) > 1 else "."
            if isinstance(flags.get("manifest"), str):
                manifest = json.loads(Path(flags["manifest"]).read_text(encoding="utf-8"))
            else:
                manifest = scan_project(
                    target,
                    languages=multi["lang"],
                    include=multi["include"],
                    exclude=multi["exclude"],
                    required_mode="lenient" if flags.get("lenient") else "strict",
                    scan_secrets=False,
                    config_path=flags["config"] if isinstance(flags.get("config"), str) else None,
                )
            res = check_environment(
                manifest,
                env=env,
                env_file=flags["env-file"] if isinstance(flags.get("env-file"), str) else None,
                lenient=bool(flags.get("lenient")),
                fail_on_dynamic=bool(flags.get("fail-on-dynamic")),
            )
            out(json.dumps(res, indent=2) if flags.get("json") else format_check_report(res))
            return int(res["exitCode"])

        if cmd == "emit":
            target = positionals[1] if len(positionals) > 1 else "."
            emit_target = _resolve_emit_target(flags)
            if isinstance(flags.get("manifest"), str):
                manifest = json.loads(Path(flags["manifest"]).read_text(encoding="utf-8"))
            else:
                manifest = scan_project(
                    target,
                    languages=multi["lang"],
                    include=multi["include"],
                    exclude=multi["exclude"],
                    required_mode="lenient" if flags.get("lenient") else "strict",
                    scan_secrets=False,
                    config_path=flags["config"] if isinstance(flags.get("config"), str) else None,
                )
            code = emit_code(manifest, emit_target)
            if isinstance(flags.get("out"), str):
                _safe_write(flags["out"], code, bool(flags.get("force")))
                out(f"Emitted {emit_target} config contract -> {flags['out']}")
            else:
                out(code.rstrip("\n"))
            return 0

        if cmd == "diff":
            if len(positionals) < 2:
                err("Usage: envy diff <base> <head>  OR  envy diff <ref1>..<ref2>")
                return 2
            arg1 = positionals[1]
            arg2 = positionals[2] if len(positionals) > 2 else None
            if not arg2 and ".." in arg1:
                base_in, head_in = arg1.split("..", 1)
                head_in = head_in or "HEAD"
            elif arg2:
                base_in, head_in = arg1, arg2
            else:
                err("Usage: envy diff <base> <head>  OR  envy diff <ref1>..<ref2>")
                return 2

            diff = diff_manifests(resolve_manifest_input(base_in), resolve_manifest_input(head_in))
            out(json.dumps(diff, indent=2) if flags.get("json") else format_diff_report(diff))
            if (flags.get("fail-on-drift") or flags.get("exit-code")) and diff["has_changes"]:
                return 1
            if flags.get("fail-on-breaking") and diff["has_breaking_changes"]:
                return 1
            return 0

        if cmd == "init":
            target = positionals[1] if len(positionals) > 1 else "."
            res = init_project(target, force=bool(flags.get("force")))
            if flags.get("json"):
                out(json.dumps(res, indent=2))
            else:
                out(f"Initialized {res['configPath']} ({len(res['languagesDetected'])} language(s) detected, {res['variablesFound']} var(s), emit target: {res['emitTarget']}).")
            return 0

        if cmd == "watch":
            target = positionals[1] if len(positionals) > 1 else "."
            debounce = int(flags["debounce"]) if isinstance(flags.get("debounce"), str) else 150
            watcher = watch_project(
                target,
                debounce_ms=debounce,
                scan_kwargs={"languages": multi["lang"], "include": multi["include"], "exclude": multi["exclude"]},
                on_initial=lambda m: out(f"Watching {target} ({m['stats']['variables_total']} vars across {m['stats']['files_scanned']} files). Press Ctrl+C to stop."),
                on_change=lambda ev: (out(f"[change: {ev['triggerFile']}]"), out(format_diff_report(ev["diff"]))) if ev["diff"]["has_changes"] else None,
            )
            try:
                while True:
                    time.sleep(0.25)
            except KeyboardInterrupt:
                watcher.close()
            return 0

        err(f'Unknown command: "{cmd}". Run "envy --help" for usage.')
        return 2
    except BrokenPipeError:
        return 0
    except Exception as exc:
        err(f"Error: {exc}")
        return 2


def main() -> None:
    raise SystemExit(run_cli(sys.argv[1:]))
