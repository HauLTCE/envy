# AGENTS.md — `envy` CLI Reference

Static config compiler: discover environment variables across 148 languages/environments, infer types, validate runtime config, detect drift, and emit typed schemas.

## Global & Common Flags
- `-v, --version` — Print version.
- `-h, --help` — Show help.
- `--json` — Emit machine-readable JSON output.
- `-f, --force` — Overwrite existing output files.
- `--lang <id1,id2>` — Restrict scan to specific language/environment IDs (comma-separated or repeatable).
- `--include <glob>` — Include only matching paths (repeatable).
- `--exclude <glob>` — Exclude matching paths (repeatable).
- `--config <PATH>` — Path to `envy.toml` config file.
- `--lenient` — Treat type/requiredness conflicts as optional/warnings instead of failing.

## Commands & Flags

### `envy scan [dir] [options]`
Scan a project for env var reads and write `.env.example` + `envy.manifest.json`.
- `dir` — Target directory (default: `.`).
- `--dry-run` / `--stdout` — Print output to stdout without writing files to disk.
- `--out-example <PATH>` — Custom output path for `.env.example`.
- `--out-manifest <PATH>` — Custom output path for `envy.manifest.json`.
- `--no-secrets` — Skip hardcoded literal secret scanning.
- `--fail-on-secrets` — Exit `1` if hardcoded literal secrets are detected.
- `--fail-on-dynamic` — Exit `1` if dynamic/unresolvable env reads are detected.
- Also accepts common flags (`--json`, `--force`, `--lang`, `--include`, `--exclude`, `--config`, `--lenient`).

### `envy check [dir] [options]`
Preflight-check required env var names against the current environment or an env file (never prints values).
- `dir` — Target directory (default: `.`).
- `--manifest <PATH>` — Validate against an existing `envy.manifest.json` instead of rescanning.
- `--env-file <PATH>` — Check values from a `.env` file.
- `--lenient` — Warn instead of failing on conflicts.
- `--json` — Emit JSON report.
- Also accepts `--lang`, `--include`, `--exclude`, `--config`.

### `envy emit [dir] [options]`
Emit typed config validation code from discovered env vars (default target: `zod`).
- `dir` — Target directory (default: `.`).
- `--manifest <PATH>` — Emit from an existing `envy.manifest.json` instead of rescanning.
- `--out <PATH>` — Write generated code to file (prints to stdout if omitted).
- `--force` — Overwrite `--out` if it exists.
- `--target <name>` or target flag: `--zod`, `--pydantic`, `--go`, `--csharp` (`--cs`, `--dotnet`), `--rust` (`--rs`), `--typescript` (`--ts`), `--java`, `--json-schema`, `--dotenv` (`--example`).
- Also accepts `--lang`, `--include`, `--exclude`, `--config`, `--lenient`.

### `envy diff <base> [head] [options]`
Compare two manifests, directories, or git refs (e.g. `envy diff main..HEAD` or `envy diff a.json b.json`).
- `--json` — Emit JSON diff report.
- `--fail-on-drift` / `--exit-code` — Exit `1` if any config changes exist.
- `--fail-on-breaking` — Exit `1` if breaking config changes exist.

### `envy watch [dir] [options]`
Watch project files and report live config drift (long-running).
- `--debounce <MS>` — Debounce interval in milliseconds.
- Also accepts `--lang`, `--include`, `--exclude`, `--json`.

### `envy init [dir] [--force]`
Scaffold an `envy.toml` tailored to the project's detected languages.

### `envy languages [--category <CAT>] [--json]`
List all supported coding languages and environments.

## Exit Codes & Agent Rules
- Start with `envy scan . --dry-run --json` before writing files so you don't overwrite `.env.example` unexpectedly.
- Exit codes: `0` = success/clean, `1` = check failed / secrets / dynamic reads / drift / breaking changes, `2` = usage/argument error.
- `envy check` never prints secret values.
