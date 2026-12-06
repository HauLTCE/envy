"""envy — Undocumented Config Detective (zero-dependency Python 3.11+ package)."""

from .check import check_environment, format_check_report, parse_env_file_keys
from .cli import init_project, run_cli, watch_project
from .config import DEFAULT_CONFIG, load_config, parse_toml
from .diff import diff_manifests, format_diff_report, resolve_manifest_input
from .emit import SUPPORTED_EMIT_TARGETS, emit_code, format_env_example
from .infer import infer_variables
from .languages import (
    LanguageAdapter,
    get_all_languages,
    list_languages,
    register_language,
    resolve_adapter,
)
from .scan import ENVY_VERSION, format_manifest, scan_project, walk_project
from .secrets import scan_literal_secrets

__all__ = [
    "DEFAULT_CONFIG",
    "ENVY_VERSION",
    "LanguageAdapter",
    "SUPPORTED_EMIT_TARGETS",
    "check_environment",
    "diff_manifests",
    "emit_code",
    "format_check_report",
    "format_diff_report",
    "format_env_example",
    "format_manifest",
    "get_all_languages",
    "infer_variables",
    "init_project",
    "list_languages",
    "load_config",
    "parse_env_file_keys",
    "parse_toml",
    "register_language",
    "resolve_adapter",
    "resolve_manifest_input",
    "run_cli",
    "scan_literal_secrets",
    "scan_project",
    "walk_project",
    "watch_project",
]
