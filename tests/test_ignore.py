import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from pytaint.cli import main
from pytaint.report.suppress import IgnoreRule, SuppressionStats, filter_findings

SQLI_APP = (
    "from flask import request\n\n\ndef h(cur):\n"
    '    cur.execute("SELECT * FROM t WHERE a = \'" + request.args.get("q") + "\'")\n'
)
CMDI_APP = (
    "import os\nfrom flask import request\n\n\ndef h():\n"
    '    os.system(request.args.get("c"))\n'
)


def run_cli(*args):
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(list(args))
    return code, stdout.getvalue(), stderr.getvalue()


class _FakeFinding:
    def __init__(self, file, vuln_type, line=3):
        self.file = file
        self.line = line
        self.vuln_type = vuln_type
        self.sink = "sink"
        self.source_kind = "request.args.get"
        self.severity = "high"
        self.cwe = "CWE-89"


class IgnoreRuleUnitTest(unittest.TestCase):
    def test_rule_and_glob_filtering(self):
        findings = [
            _FakeFinding("legacy/a.py", "SQLI"),
            _FakeFinding("app.py", "SQLI"),
            _FakeFinding("legacy/b.py", "CMDI"),
            _FakeFinding("tests/test_x.py", "XSS"),
        ]
        rules = [
            IgnoreRule(rule="SQLI", path="legacy/*"),
            IgnoreRule(rule="*", path="tests/*"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            kept, stats = filter_findings(findings, Path(tmp), None, rules)
        self.assertEqual([f.file for f in kept], ["app.py", "legacy/b.py"])
        self.assertEqual(stats, SuppressionStats(inline=0, baseline=0, ignored=2))

    def test_segment_pattern_matches_nested_path(self):
        findings = [_FakeFinding("pkg/tests/test_x.py", "SQLI")]
        with tempfile.TemporaryDirectory() as tmp:
            kept, stats = filter_findings(
                findings,
                Path(tmp),
                None,
                [IgnoreRule(rule="*", path="tests")],
            )
        self.assertEqual(kept, [])
        self.assertEqual(stats.ignored, 1)


class IgnoreRuleCliTest(unittest.TestCase):
    def _project(self, root: Path, with_config: bool) -> None:
        (root / "legacy").mkdir()
        (root / "legacy" / "a.py").write_text(SQLI_APP, encoding="utf-8")
        (root / "app.py").write_text(CMDI_APP, encoding="utf-8")
        if with_config:
            (root / "pytaint.toml").write_text(
                "[tool.pytaint]\n"
                "[[tool.pytaint.ignore]]\n"
                'rule = "SQLI"\n'
                'path = "legacy/*"\n'
                'reason = "历史代码，已确认安全"\n',
                encoding="utf-8",
            )

    def test_config_ignore_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._project(root, with_config=True)
            code, out, _ = run_cli("scan", tmp, "--format", "json", "--exit-zero")
        payload = json.loads(out)
        self.assertEqual({f["vuln_type"] for f in payload["findings"]}, {"CMDI"})
        self.assertEqual(payload["stats"]["suppressed"], 1)

    def test_cli_ignore_spec_and_override_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._project(root, with_config=True)
            # CLI 替换配置规则：忽略 CMDI（app.py）而不是配置里的 SQLI
            code, out, _ = run_cli(
                "scan", tmp, "--format", "json", "--exit-zero", "--ignore", "*:app.py"
            )
            payload = json.loads(out)
            self.assertEqual(code, 0)
            self.assertEqual({f["vuln_type"] for f in payload["findings"]}, {"SQLI"})
            self.assertEqual(payload["stats"]["suppressed"], 1)

    def test_invalid_ignore_spec_returns_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._project(root, with_config=False)
            code, _, err = run_cli("scan", tmp, "--ignore", "SQLI_ONLY")
            self.assertEqual(code, 2)
            self.assertIn("--ignore", err)

    def test_invalid_config_ignore_entry_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._project(root, with_config=False)
            (root / "pytaint.toml").write_text(
                "[tool.pytaint]\n[[tool.pytaint.ignore]]\nrule = \"SQLI\"\n",
                encoding="utf-8",
            )
            code, _, err = run_cli("scan", tmp)
            self.assertEqual(code, 2)
            self.assertIn("配置加载失败", err)


if __name__ == "__main__":
    unittest.main()
