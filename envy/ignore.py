"""Gitignore/envyignore pattern matching and hard .env secret-file exclusion."""

from __future__ import annotations

import re
from pathlib import Path

DEFAULT_IGNORE_DIRS: frozenset[str] = frozenset({
    ".git", ".hg", ".svn", "node_modules", ".pnpm-store", "dist", "build", "out",
    "target", "coverage", ".next", ".nuxt", ".svelte-kit", ".astro", ".vercel",
    ".netlify", ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", ".tox", ".gradle", ".idea", ".vscode", ".vs", ".terraform",
    ".envy-cache", "vendor", "Pods", "DerivedData", ".dart_tool", "_build", "deps",
    "elm-stuff", ".stack-work", "dist-newstyle", ".zig-cache", "zig-out", "bin", "obj",
    "*.egg-info",
})


def is_forbidden_env_file(basename: str) -> bool:
    """Return True for .env, .env.*, and private key files that envy must NEVER read."""
    lower = basename.lower()
    if lower == ".env" or lower.startswith(".env."):
        return True
    if lower.endswith((".pem", ".key", ".p12", ".pfx")):
        return True
    return False


def _compile_pattern(pattern: str) -> tuple[re.Pattern[str], bool, bool]:
    raw = pattern.strip()
    negated = raw.startswith("!")
    if negated:
        raw = raw[1:]
    dir_only = raw.endswith("/")
    if dir_only:
        raw = raw[:-1]
    anchored = raw.startswith("/")
    if anchored:
        raw = raw[1:]
    has_slash = "/" in raw

    expr = re.escape(raw)
    expr = expr.replace(r"\*\*/", "(?:.*/)?")
    expr = expr.replace(r"/\*\*", "(?:/.*)?")
    expr = expr.replace(r"\*\*", ".*")
    expr = expr.replace(r"\*", "[^/]*")
    expr = expr.replace(r"\?", "[^/]")

    prefix = "^" if (anchored or has_slash) else "(?:^|/)"
    suffix = "(?:/|$)" if dir_only else "(?:/.*|$)"
    return re.compile(prefix + expr + suffix), negated, dir_only


class IgnoreMatcher:
    """Evaluates gitignore-style pattern lists against POSIX relative paths."""

    def __init__(self, patterns: list[str] | None = None) -> None:
        self._rules: list[tuple[re.Pattern[str], bool, bool]] = []
        for line in patterns or []:
            trimmed = line.strip()
            if not trimmed or trimmed.startswith("#"):
                continue
            self._rules.append(_compile_pattern(trimmed))

    def ignores(self, rel_posix_path: str, is_dir: bool = False) -> bool:
        ignored = False
        for regex, negated, dir_only in self._rules:
            if dir_only and not is_dir:
                if regex.search(rel_posix_path + "/"):
                    ignored = not negated
                continue
            if regex.search(rel_posix_path):
                ignored = not negated
        return ignored


def load_ignore_matcher(root_dir: str | Path, extra_patterns: list[str] | None = None) -> IgnoreMatcher:
    lines: list[str] = []
    root = Path(root_dir)
    for name in (".gitignore", ".envyignore"):
        fp = root / name
        if fp.is_file():
            try:
                lines.extend(fp.read_text(encoding="utf-8", errors="ignore").splitlines())
            except OSError:
                pass
    if extra_patterns:
        lines.extend(extra_patterns)
    return IgnoreMatcher(lines)


def glob_to_regex(glob: str) -> re.Pattern[str]:
    norm = glob.replace("\\", "/")
    if norm.startswith("./"):
        norm = norm[2:]
    expr = re.escape(norm)
    expr = expr.replace(r"\*\*/", "(?:.*/)?")
    expr = expr.replace(r"/\*\*", "(?:/.*)?")
    expr = expr.replace(r"\*\*", ".*")
    expr = expr.replace(r"\*", "[^/]*")
    expr = expr.replace(r"\?", "[^/]")
    return re.compile("^" + expr + "$")
