import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from pytaint.cli import main
from pytaint.config import load_config
from pytaint.frontend.parser import scan_path

ROOT = Path(__file__).resolve().parents[1]

MEDIUM_APP = (
    "from flask import request\n\n\ndef h():\n"
    '    return open("files/" + request.args.get("p")).read()\n'
)


def run_cli(*args):
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(list(args))
    return code, stdout.getvalue(), stderr.getvalue()


class ExcludeTest(unittest.TestCase):
    def test_scan_path_exclude_glob_and_segment(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                'from flask import request\n\n\ndef h():\n'
                '    return open("files/" + request.args.get("p")).read()\n',
                encoding="utf-8",
            )
            (root / "tests").mkdir()
            (root / "tests" / "test_app.py").write_text(
                'from flask import request\n\n\ndef h():\n'
                '    return open("files/" + request.args.get("p")).read()\n',
                encoding="utf-8",
            )
            self.assertEqual(scan_path(root).file_count, 2)
            self.assertEqual(scan_path(root, exclude=["tests/*"]).file_count, 1)
            self.assertEqual(scan_path(root, exclude=["tests"]).file_count, 1)

    def test_cli_exclude_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(MEDIUM_APP, encoding="utf-8")
            (root / "tests").mkdir()
            (root / "tests" / "test_app.py").write_text(MEDIUM_APP, encoding="utf-8")
            code, out, _ = run_cli(
                "scan", tmp, "--exclude", "tests/*", "--format", "json", "--exit-zero"
            )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["stats"]["files"], 1)
        self.assertEqual(len(payload["findings"]), 1)


class ConfigFileTest(unittest.TestCase):
    def _project(self, root: Path) -> None:
        (root / "app.py").write_text(MEDIUM_APP, encoding="utf-8")

    def test_auto_discovered_config_fail_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._project(root)
            (root / "pytaint.toml").write_text(
                '[tool.pytaint]\nfail-on = "medium"\n', encoding="utf-8"
            )
            code, _, _ = run_cli("scan", tmp, "--format", "json")
            self.assertEqual(code, 1)  # 配置把阈值降到 medium

            # CLI 显式参数优先
            code, _, _ = run_cli("scan", tmp, "--format", "json", "--fail-on", "high")
            self.assertEqual(code, 0)

    def test_no_config_ignores_config_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._project(root)
            (root / "pytaint.toml").write_text(
                '[tool.pytaint]\nfail-on = "medium"\n', encoding="utf-8"
            )
            code, _, _ = run_cli("scan", tmp, "--format", "json", "--no-config")
            self.assertEqual(code, 0)

    def test_config_exclude_and_explicit_config_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "proj"
            project.mkdir()
            self._project(project)
            (project / "tests").mkdir()
            (project / "tests" / "test_app.py").write_text(MEDIUM_APP, encoding="utf-8")
            config = root / "custom.toml"
            config.write_text(
                '[tool.pytaint]\nexclude = ["tests/*"]\n', encoding="utf-8"
            )
            code, out, _ = run_cli(
                "scan", str(project), "--config", str(config), "--format", "json", "--exit-zero"
            )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["stats"]["files"], 1)

    def test_config_rules_relative_to_config_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "rules.yaml").write_text(
                "version: 1\nsinks:\n  - match: call\n    name: custom_sink\n"
                "    type: CMDI\n    severity: high\n    cwe: CWE-78\n",
                encoding="utf-8",
            )
            app = root / "app"
            app.mkdir()
            (app / "app.py").write_text(
                "from flask import request\n\n\ndef h():\n"
                '    custom_sink(request.args.get("c"))\n',
                encoding="utf-8",
            )
            (app / "pytaint.toml").write_text(
                '[tool.pytaint]\nrules = ["../rules.yaml"]\n', encoding="utf-8"
            )
            code, out, _ = run_cli(
                "scan", str(app), "--format", "json", "--exit-zero"
            )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(len(payload["findings"]), 1)
        self.assertEqual(payload["findings"][0]["vuln_type"], "CMDI")

    def test_invalid_config_reports_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._project(root)
            (root / "pytaint.toml").write_text(
                '[tool.pytaint]\nfail-on = "sometimes"\n', encoding="utf-8"
            )
            code, _, err = run_cli("scan", tmp)
            self.assertEqual(code, 2)
            self.assertIn("配置加载失败", err)

    def test_unknown_key_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "pytaint.toml"
            config.write_text(
                '[tool.pytaint]\nfail_on = "high"\n', encoding="utf-8"
            )
            with self.assertRaises(ValueError):
                load_config(config)


class SeverityFilterTest(unittest.TestCase):
    def test_min_severity_filters_medium_path_finding(self):
        code, out, _ = run_cli(
            "scan",
            str(ROOT / "examples" / "vuln_flask"),
            "--format",
            "json",
            "--exit-zero",
        )
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)["findings"]), 4)

        code, out, _ = run_cli(
            "scan",
            str(ROOT / "examples" / "vuln_flask"),
            "--format",
            "json",
            "--exit-zero",
            "--min-severity",
            "high",
        )
        payload = json.loads(out)
        self.assertEqual(len(payload["findings"]), 3)
        self.assertEqual({f["severity"] for f in payload["findings"]}, {"high"})


class ConfigBaselineBootstrapTest(unittest.TestCase):
    def test_config_baseline_missing_bootstraps_with_write_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(MEDIUM_APP, encoding="utf-8")
            (root / "pytaint.toml").write_text(
                '[tool.pytaint]\nbaseline = "base.json"\n', encoding="utf-8"
            )
            code, out, err = run_cli(
                "scan",
                tmp,
                "--format",
                "json",
                "--write-baseline",
                str(root / "base.json"),
            )
            self.assertEqual(code, 0)  # medium + 默认 fail-on high
            self.assertEqual(len(json.loads(out)["findings"]), 1)
            self.assertIn("已写入基线", err)
            self.assertTrue((root / "base.json").is_file())

            code, out, _ = run_cli("scan", tmp, "--format", "json")
            payload = json.loads(out)
            self.assertEqual(code, 0)
            self.assertEqual(payload["findings"], [])
            self.assertEqual(payload["stats"]["suppressed"], 1)


if __name__ == "__main__":
    unittest.main()
