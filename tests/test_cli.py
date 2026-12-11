import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from pytaint.cli import main

SAMPLE = '''
from flask import Flask, request

app = Flask(__name__)


@app.route("/search")
def search():
    q = request.args.get("q")
    return q
'''


def run_cli(argv):
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class CliTest(unittest.TestCase):
    def test_json_scan_returns_index_and_empty_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "app.py").write_text(SAMPLE, encoding="utf-8")
            code, out, _ = run_cli(["scan", tmp, "--format", "json"])

            self.assertEqual(code, 0)
            payload = json.loads(out)
            self.assertEqual(payload["tool"]["name"], "pytaint")
            self.assertEqual(payload["stats"]["files"], 1)
            self.assertEqual(payload["stats"]["routes"], 1)
            self.assertEqual(payload["routes"][0]["path"], "/search")
            self.assertEqual(payload["findings"], [])
            self.assertFalse(payload["analysis"]["enabled"])

    def test_text_scan_reports_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "app.py").write_text(SAMPLE, encoding="utf-8")
            code, out, _ = run_cli(["scan", tmp])

            self.assertEqual(code, 0)
            self.assertIn("Python 文件: 1", out)
            self.assertIn("识别到的路由: 1", out)

    def test_missing_path_returns_2(self):
        code, _, err = run_cli(["scan", "definitely-not-a-real-path-77a1"])
        self.assertEqual(code, 2)
        self.assertIn("路径不存在", err)


if __name__ == "__main__":
    unittest.main()
