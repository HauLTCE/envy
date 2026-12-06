"""Comprehensive Python unittest suite for envy (core, AST, 148 languages, 200 repos)."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from envy import (
    LanguageAdapter,
    SUPPORTED_EMIT_TARGETS,
    check_environment,
    diff_manifests,
    emit_code,
    format_check_report,
    format_diff_report,
    format_env_example,
    format_manifest,
    init_project,
    list_languages,
    register_language,
    run_cli,
    scan_project,
    watch_project,
)


def write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


class TestEnvyPythonCore(unittest.TestCase):
    def test_python_ast_and_jsts_deep_scan(self) -> None:
        with tempfile.TemporaryDirectory(prefix="envy-py-core-") as tmp:
            root = Path(tmp)
            write_files(root, {
                "app/settings.py": "\n".join([
                    "# os.environ['COMMENTED_OUT']",
                    "import os",
                    'db = os.environ["DATABASE_URL"]',
                    'port = int(os.getenv("PORT", "5432"))',
                    "dyn = os.environ[key_name]",
                    "class Settings(BaseSettings):",
                    "    stripe_api_key: str",
                    "    debug: bool = False",
                ]),
                "web/index.ts": "\n".join([
                    "// process.env.IGNORED_TS",
                    'const url = process.env.DATABASE_URL || "postgres://localhost/dev";',
                    'const { JWT_SECRET, LOG_LEVEL = "info" } = process.env;',
                    "const env = process.env;",
                    "const reg = env.AWS_REGION;",
                    "const v = import.meta.env.VITE_API_URL;",
                ]),
            })

            manifest = scan_project(root)
            by_name = {v["name"]: v for v in manifest["variables"]}

            self.assertNotIn("COMMENTED_OUT", by_name)
            self.assertNotIn("IGNORED_TS", by_name)
            self.assertTrue(by_name["DATABASE_URL"]["required"])
            self.assertEqual(by_name["DATABASE_URL"]["type_hint"], "url")
            self.assertEqual(len(by_name["DATABASE_URL"]["conflicts"]), 1)

            self.assertFalse(by_name["PORT"]["required"])
            self.assertEqual(by_name["PORT"]["type_hint"], "number")
            self.assertTrue(by_name["STRIPE_API_KEY"]["required"])
            self.assertFalse(by_name["DEBUG"]["required"])
            self.assertEqual(by_name["DEBUG"]["type_hint"], "boolean")
            self.assertTrue(by_name["JWT_SECRET"]["required"])
            self.assertFalse(by_name["LOG_LEVEL"]["required"])
            self.assertTrue(by_name["AWS_REGION"]["required"])
            self.assertTrue(by_name["VITE_API_URL"]["required"])
            self.assertEqual(len(manifest["dynamic_reads"]), 1)

    def test_security_and_determinism(self) -> None:
        secret_canary = "SUPER_SECRET_PYTHON_CANARY_987654"
        fake_aws = "AKIAIOSFODNN7REALKEY"
        with tempfile.TemporaryDirectory(prefix="envy-py-sec-") as tmp:
            root = Path(tmp)
            write_files(root, {
                ".env": f"SECRET_KEY={secret_canary}\nHIDDEN_ONLY=abc\n",
                "src/app.py": f'import os\nk = os.environ["SECRET_KEY"]\naws = "{fake_aws}"\n',
            })

            m1 = scan_project(root, scanned_label="./fixture")
            m2 = scan_project(root, scanned_label="./fixture")
            j1, j2 = format_manifest(m1), format_manifest(m2)
            self.assertEqual(j1, j2)
            self.assertEqual(format_env_example(m1), format_env_example(m2))

            self.assertNotIn(secret_canary, j1)
            self.assertNotIn("HIDDEN_ONLY", j1)
            self.assertNotIn(fake_aws, j1)
            self.assertEqual(len(m1["literal_secrets"]), 1)
            self.assertTrue(m1["literal_secrets"][0]["hash"].startswith("sha256:"))

            chk = check_environment(m1, env={"SECRET_KEY": "", "OTHER": secret_canary})
            self.assertFalse(chk["ok"])
            self.assertEqual(chk["exitCode"], 1)
            rep = format_check_report(chk)
            self.assertIn("SECRET_KEY", rep)
            self.assertNotIn(secret_canary, rep)

    def test_emit_all_targets_and_diff_and_cli(self) -> None:
        with tempfile.TemporaryDirectory(prefix="envy-py-cli-") as tmp:
            root = Path(tmp)
            write_files(root, {
                "app.py": 'import os\ndb = os.environ["DATABASE_URL"]\nport = os.getenv("PORT", "8000")\n',
            })
            manifest = scan_project(root)
            for target in SUPPORTED_EMIT_TARGETS:
                code = emit_code(manifest, target)
                self.assertIn("DATABASE_URL", code)
                if target == "json-schema":
                    schema = json.loads(code)
                    self.assertIn("DATABASE_URL", schema["required"])
                    self.assertNotIn("PORT", schema["required"])

            out_lines: list[str] = []
            err_lines: list[str] = []
            self.assertEqual(run_cli(["scan", str(root)], stdout=out_lines.append, stderr=err_lines.append), 0)
            self.assertTrue((root / ".env.example").is_file())
            self.assertTrue((root / "envy.manifest.json").is_file())
            # Overwrite protection without --force
            self.assertEqual(run_cli(["scan", str(root)], stdout=out_lines.append, stderr=err_lines.append), 2)
            self.assertEqual(run_cli(["scan", str(root), "--force"], stdout=out_lines.append, stderr=err_lines.append), 0)
            # Check
            self.assertEqual(run_cli(["check", str(root)], stdout=out_lines.append, stderr=err_lines.append, env={}), 1)
            self.assertEqual(run_cli(["check", str(root)], stdout=out_lines.append, stderr=err_lines.append, env={"DATABASE_URL": "ok"}), 0)
            # Init
            init_res = init_project(root)
            self.assertEqual(init_res["emitTarget"], "pydantic")
            with self.assertRaises(FileExistsError):
                init_project(root)

    def test_watch_and_custom_plugin(self) -> None:
        register_language(LanguageAdapter(
            id="py-custom-dsl",
            name="Py Custom DSL",
            category="custom",
            extensions=[".pdsl"],
            scan=lambda content, file, language: (
                [{"name": "CUSTOM_PY_VAR", "file": file, "line": 1, "language": language, "pattern": "custom", "required": True, "reason": "unconditional_use", "typeHint": "string"}]
                if "CUSTOM_PY_VAR" in content else [],
                [],
            ),
        ))
        with tempfile.TemporaryDirectory(prefix="envy-py-watch-") as tmp:
            root = Path(tmp)
            write_files(root, {"a.pdsl": "READ CUSTOM_PY_VAR", "app.py": 'import os\nx = os.environ["ONE"]\n'})
            m = scan_project(root)
            names = {v["name"] for v in m["variables"]}
            self.assertIn("CUSTOM_PY_VAR", names)

            events: list[dict] = []
            w = watch_project(root, debounce_ms=60, on_change=events.append)
            try:
                time.sleep(0.1)
                (root / "app.py").write_text('import os\nx = os.environ["ONE"]\ny = os.environ["TWO"]\n', encoding="utf-8")
                deadline = time.time() + 2.0
                while not events and time.time() < deadline:
                    time.sleep(0.05)
            finally:
                w.close()
            self.assertTrue(events)
            self.assertTrue(any(v["name"] == "TWO" for v in events[-1]["diff"]["added"]))

    def test_registry_100_plus_languages_and_200_repo_corpus(self) -> None:
        langs = list_languages()
        self.assertGreaterEqual(len(langs), 140)

        templates = [
            lambda n: ({"src/app.ts": f'const a = process.env.R{n}_DB_URL;\nconst b = process.env.R{n}_PORT ?? "3000";\n'}, [f"R{n}_DB_URL"], "zod"),
            lambda n: ({"app.py": f'import os\na = os.environ["R{n}_PY_KEY"]\nb = os.getenv("R{n}_OPT", "1")\n'}, [f"R{n}_PY_KEY"], "pydantic"),
            lambda n: ({"main.go": f'package main\nfunc main() {{ _ = os.Getenv("R{n}_GO_DSN") }}\n'}, [f"R{n}_GO_DSN"], "go"),
            lambda n: ({"src/main.rs": f'fn main() {{ let _ = env!("R{n}_RS_KEY"); }}\n'}, [f"R{n}_RS_KEY"], "rust"),
            lambda n: ({"App.java": f'class App {{ String k = System.getenv("R{n}_JAVA_KEY"); }}\n'}, [f"R{n}_JAVA_KEY"], "java"),
            lambda n: ({"Program.cs": f'var k = Environment.GetEnvironmentVariable("R{n}_CS_KEY");\n'}, [f"R{n}_CS_KEY"], "csharp"),
            lambda n: ({"index.php": f"<?php\n$k = env('R{n}_PHP_KEY');\n"}, [f"R{n}_PHP_KEY"], "json-schema"),
            lambda n: ({"app.rb": f'k = ENV["R{n}_RB_KEY"]\n'}, [f"R{n}_RB_KEY"], "dotenv"),
            lambda n: ({"deploy.sh": f'echo "${{R{n}_SH_KEY:?req}}"\n', "Dockerfile": f"ARG R{n}_SHA\n"}, [f"R{n}_SH_KEY", f"R{n}_SHA"], "typescript"),
            lambda n: ({"prisma/schema.prisma": f'datasource db {{ url = env("R{n}_PRISMA_URL") }}\n', ".github/workflows/ci.yml": f"env:\n  T: ${{{{ secrets.R{n}_GHA_TOK }}}}\n"}, [f"R{n}_PRISMA_URL", f"R{n}_GHA_TOK"], "json-schema"),
        ]

        with tempfile.TemporaryDirectory(prefix="envy-py-200-") as tmp:
            base = Path(tmp)
            for i in range(1, 201):
                files, reqs, target = templates[(i - 1) % len(templates)](i)
                repo = base / f"repo-{i}"
                write_files(repo, {**files, ".env": f"DECOY_{i}=SECRET_CANARY_{i}\n"})
                m1 = scan_project(repo, scanned_label=f"repo-{i}")
                m2 = scan_project(repo, scanned_label=f"repo-{i}")
                j1 = format_manifest(m1)
                self.assertEqual(j1, format_manifest(m2))
                self.assertNotIn(f"SECRET_CANARY_{i}", j1)
                found = {v["name"] for v in m1["variables"]}
                for r in reqs:
                    self.assertIn(r, found)
                self.assertFalse(check_environment(m1, env={})["ok"])
                self.assertTrue(check_environment(m1, env={r: "ok" for r in reqs})["ok"])
                self.assertGreater(len(emit_code(m1, target)), 20)
                self.assertFalse(diff_manifests(m1, m2)["has_changes"])


if __name__ == "__main__":
    unittest.main()
