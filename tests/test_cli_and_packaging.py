"""Expanded CLI contract, security hardening, and edge-case tests for envy."""

from __future__ import annotations

import io
import json
import pathlib
import subprocess
import sys
import tarfile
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

    def test_scan_empty_directory_and_no_files_written_in_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = _run_cli("scan", tmp, "--json", "--dry-run")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertIsInstance(payload, dict)
            self.assertFalse((pathlib.Path(tmp) / ".env.example").exists())
            self.assertFalse((pathlib.Path(tmp) / "envy.manifest.json").exists())

    def test_emit_all_major_targets_on_sample_project(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / "app.py").write_text(
                'import os\nPORT = int(os.environ["PORT"])\nDEBUG = os.getenv("DEBUG", "false")\n',
                encoding="utf-8",
            )
            for target_flag in ("--zod", "--pydantic", "--go", "--rust", "--csharp", "--java", "--ts", "--json-schema"):
                proc = _run_cli("emit", tmp, target_flag)
                self.assertEqual(proc.returncode, 0, f"{target_flag} failed: {proc.stderr}")
                self.assertIn("PORT", proc.stdout)

    def test_check_fails_when_required_var_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / "app.py").write_text(
                'import os\nTOKEN = os.environ["ENVY_TEST_MISSING_REQ_VAR_999"]\n',
                encoding="utf-8",
            )
            proc = _run_cli("check", tmp, "--json")
            self.assertNotEqual(proc.returncode, 0)
            payload = json.loads(proc.stdout)
            self.assertIsInstance(payload, dict)

    def test_diff_detects_added_and_removed_vars(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d1 = pathlib.Path(tmp) / "v1"
            d2 = pathlib.Path(tmp) / "v2"
            d1.mkdir()
            d2.mkdir()
            (d1 / "a.py").write_text('import os\nA = os.environ["OLD_VAR"]\n', encoding="utf-8")
            (d2 / "a.py").write_text('import os\nB = os.environ["NEW_VAR"]\n', encoding="utf-8")
            proc = _run_cli("diff", str(d1), str(d2), "--json", "--fail-on-drift")
            self.assertEqual(proc.returncode, 1)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["has_changes"])

    def test_init_scaffolds_envy_toml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / "main.py").write_text('import os\nX = os.getenv("X")\n', encoding="utf-8")
            proc = _run_cli("init", tmp)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue((pathlib.Path(tmp) / "envy.toml").is_file())

    def test_safe_extract_tar_blocks_path_traversal(self) -> None:
        from envy.diff import _safe_extract_tar

        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            info = tarfile.TarInfo(name="../evil.txt")
            data = b"pwned"
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        buf.seek(0)
        with tempfile.TemporaryDirectory() as tmp:
            dest = pathlib.Path(tmp) / "out"
            dest.mkdir()
            with tarfile.open(fileobj=buf, mode="r:") as tf:
                with self.assertRaises(Exception):
                    _safe_extract_tar(tf, dest)
            self.assertFalse((pathlib.Path(tmp) / "evil.txt").exists())

    def test_unknown_command_exits_nonzero(self) -> None:
        proc = _run_cli("totally-unknown-cmd")
        self.assertNotEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
