import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from pytaint.cli import main

ROOT = Path(__file__).resolve().parents[1]


def run_cli(*args):
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(list(args))
    return code, stdout.getvalue(), stderr.getvalue()


class HtmlReportTest(unittest.TestCase):
    def test_example_html_report_contains_findings_and_snippets(self):
        code, out, _ = run_cli(
            "scan",
            str(ROOT / "examples" / "vuln_flask"),
            "--format",
            "html",
            "--exit-zero",
        )
        self.assertEqual(code, 0)
        self.assertIn("<!DOCTYPE html>", out)
        self.assertIn("SQLI", out)
        self.assertIn("cursor.execute", out)
        self.assertIn("app.py:23", out)
        self.assertIn('<span class="badge"', out)
        self.assertIn("line-hit", out)  # 命中行高亮

    def test_html_escapes_source_and_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "app.py").write_text(
                "import os\nfrom flask import request\n\n\ndef h():\n"
                '    os.system("<b>" + request.args.get("c"))\n',
                encoding="utf-8",
            )
            code, out, _ = run_cli("scan", tmp, "--format", "html", "--exit-zero")
        self.assertEqual(code, 0)
        self.assertIn("&lt;b&gt;", out)
        self.assertNotIn('os.system("<b>', out)

    def test_html_shows_suppressed_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "app.py").write_text(
                "import os\nfrom flask import request\n\n\ndef h():\n"
                '    os.system(request.args.get("c"))  # pytaint: ignore\n',
                encoding="utf-8",
            )
            code, out, _ = run_cli("scan", tmp, "--format", "html")
        self.assertEqual(code, 0)
        self.assertIn("已抑制 1 条", out)
        self.assertIn("未发现污点路径", out)


if __name__ == "__main__":
    unittest.main()
