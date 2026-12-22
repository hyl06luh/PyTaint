import json
import tempfile
import unittest
from pathlib import Path

from pytaint.report.suppress import (
    SuppressionStats,
    baseline_key,
    filter_findings,
    load_baseline,
    parse_inline_ignores,
    write_baseline,
)

ROOT = Path(__file__).resolve().parents[1]


class IgnoreCommentTest(unittest.TestCase):
    def test_parse_variants(self):
        source = "\n".join(
            [
                "os.system(x)  # pytaint: ignore",
                "cur.execute(sql)  # pytaint: ignore[SQLI, CMDI] -- 约定安全",
                "open(p)  # pytaint: ignore[SQLI]",
                "os.system(y)",
            ]
        )
        ignores = parse_inline_ignores(source)
        self.assertIsNone(ignores[1])
        self.assertEqual(ignores[2], frozenset({"SQLI", "CMDI"}))
        self.assertEqual(ignores[3], frozenset({"SQLI"}))
        self.assertNotIn(4, ignores)


class _FakeFinding:
    def __init__(self, file, line, vuln_type, sink, source_kind="request.args.get"):
        self.file = file
        self.line = line
        self.vuln_type = vuln_type
        self.sink = sink
        self.source_kind = source_kind
        self.severity = "high"
        self.cwe = "CWE-89"


class FilterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        (self.dir / "app.py").write_text(
            "\n".join(
                [
                    "def h(cur):",
                    '    os.system(x)  # pytaint: ignore',
                    '    cur.execute(f"..." )  # pytaint: ignore[SQLI]',
                    "    x = 1",
                    '    cur.execute("..." + q)',
                ]
            ),
            encoding="utf-8",
        )
        self.findings = [
            _FakeFinding("app.py", 2, "CMDI", "os.system"),
            _FakeFinding("app.py", 3, "SQLI", "cur.execute"),
            _FakeFinding("app.py", 5, "SQLI", "cur.execute"),
        ]

    def tearDown(self):
        self.tmp.cleanup()

    def test_inline_ignores_type_specific(self):
        kept, stats = filter_findings(self.findings, self.dir)
        self.assertEqual([f.line for f in kept], [5])
        self.assertEqual(stats, SuppressionStats(inline=2, baseline=0))

    def test_ignore_comment_on_previous_line(self):
        (self.dir / "prev.py").write_text(
            "def h():\n    # pytaint: ignore\n    os.system(x)\n", encoding="utf-8"
        )
        kept, stats = filter_findings(
            [_FakeFinding("prev.py", 3, "CMDI", "os.system")], self.dir
        )
        self.assertEqual(kept, [])
        self.assertEqual(stats.inline, 1)

    def test_baseline_roundtrip(self):
        baseline = self.dir / "baseline.json"
        write_baseline(baseline, self.findings[2:])
        keys = load_baseline(baseline)

        kept, stats = filter_findings(self.findings, self.dir, keys)
        # 2：内联忽略；3：SQLI 内联忽略；4：基线
        self.assertEqual(kept, [])
        self.assertEqual(stats, SuppressionStats(inline=2, baseline=1))

    def test_baseline_key_is_stable_for_same_finding(self):
        finding = self.findings[2]
        self.assertEqual(
            baseline_key(finding),
            "app.py|5|SQLI|cur.execute|request.args.get",
        )

    def test_baseline_matches_after_line_shift(self):
        baseline = self.dir / "baseline.json"
        write_baseline(baseline, [self.findings[2]])
        keys = load_baseline(baseline)
        shifted = _FakeFinding("app.py", 9, "SQLI", "cur.execute")
        kept, stats = filter_findings([shifted], self.dir, keys)
        # M14：行号变化后按模糊键（文件/类型/sink/source_kind）仍可命中基线
        self.assertEqual(kept, [])
        self.assertEqual(stats.baseline, 1)

    def test_baseline_fuzzy_requires_same_sink_and_type(self):
        baseline = self.dir / "baseline.json"
        write_baseline(baseline, [self.findings[2]])
        keys = load_baseline(baseline)
        other = _FakeFinding("app.py", 9, "SQLI", "os.system")
        kept, stats = filter_findings([other], self.dir, keys)
        self.assertEqual(len(kept), 1)
        self.assertEqual(stats.baseline, 0)

    def test_invalid_baseline_is_rejected(self):
        bad = self.dir / "bad.json"
        bad.write_text('{"version": 99, "findings": []}', encoding="utf-8")
        with self.assertRaises(ValueError):
            load_baseline(bad)
        bad.write_text("not json", encoding="utf-8")
        with self.assertRaises(ValueError):
            load_baseline(bad)


class CliSuppressionTest(unittest.TestCase):
    def _run(self, *args):
        from pytaint.cli import main

        import contextlib
        import io

        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(list(args))
        return code, stdout.getvalue(), stderr.getvalue()

    def test_write_then_apply_baseline_suppresses_example_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            baseline = str(Path(tmp) / "base.json")
            code, out, err = self._run(
                "scan",
                str(ROOT / "examples" / "vuln_flask"),
                "--format",
                "json",
                "--write-baseline",
                baseline,
            )
            self.assertEqual(code, 1)  # 写基线不改变本次报告的退出码
            self.assertIn("已写入基线", err)
            self.assertEqual(len(json.loads(out)["findings"]), 4)

            code, out, _ = self._run(
                "scan",
                str(ROOT / "examples" / "vuln_flask"),
                "--format",
                "json",
                "--baseline",
                baseline,
            )
            self.assertEqual(code, 0)
            payload = json.loads(out)
            self.assertEqual(payload["findings"], [])
            self.assertEqual(payload["stats"]["suppressed"], 4)

    def test_inline_ignore_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "app.py"
            app.write_text(
                "import os\nfrom flask import request\n\n\ndef h():\n"
                '    os.system(request.args.get("c"))  # pytaint: ignore -- 固定输入\n',
                encoding="utf-8",
            )
            code, out, _ = self._run("scan", tmp)
            self.assertEqual(code, 0)
            self.assertIn("已抑制 1 条", out)

    def test_corrupt_baseline_returns_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{oops", encoding="utf-8")
            code, _, err = self._run(
                "scan", str(ROOT / "examples" / "vuln_flask"), "--baseline", str(bad)
            )
            self.assertEqual(code, 2)
            self.assertIn("基线加载失败", err)


if __name__ == "__main__":
    unittest.main()
