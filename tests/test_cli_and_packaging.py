"""CLI contract, packaging metadata, and dual-runtime sync tests for envy."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "envy", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )


class TestEnvyCliAndPackaging(unittest.TestCase):
    def test_zero_runtime_dependencies(self) -> None:
        py = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(py["project"].get("dependencies", []), [])
        pkg = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
        self.assertEqual(pkg.get("dependencies", {}), {})

    def test_python_and_node_versions_match(self) -> None:
        py_ver = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
        js_ver = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))["version"]
        self.assertEqual(py_ver, js_ver)
        proc = _run_cli("--version")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(py_ver, proc.stdout)

    def test_help_flag(self) -> None:
        proc = _run_cli("--help")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for subcmd in ("scan", "check", "emit", "diff", "init", "languages"):
            self.assertIn(subcmd, proc.stdout)

    def test_languages_json_valid_and_nonempty(self) -> None:
        proc = _run_cli("languages", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertIsInstance(data, (list, dict))
        self.assertTrue(len(data) > 0)

    def test_scan_empty_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = _run_cli("scan", tmp, "--json", "--dry-run")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertIsInstance(payload, dict)

    def test_unknown_command_exits_nonzero(self) -> None:
        proc = _run_cli("totally-unknown-cmd")
        self.assertNotEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
