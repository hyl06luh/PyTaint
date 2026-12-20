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
    def test_json_scan_returns_index_and_analysis_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "app.py").write_text(SAMPLE, encoding="utf-8")
            code, out, _ = run_cli(["scan", tmp, "--format", "json"])

            self.assertEqual(code, 0)
            payload = json.loads(out)
            self.assertEqual(payload["tool"]["name"], "pytaint")
            self.assertEqual(payload["stats"]["files"], 1)
            self.assertEqual(payload["stats"]["routes"], 1)
            self.assertEqual(payload["routes"][0]["path"], "/search")
            # 样例只有 source 没有 sink：findings 为空但分析已启用
            self.assertEqual(payload["findings"], [])
            self.assertTrue(payload["analysis"]["enabled"])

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

    def test_scan_reports_findings_and_exit_code_1(self):
        examples = Path(__file__).resolve().parents[1] / "examples" / "vuln_flask"
        code, out, _ = run_cli(["scan", str(examples), "--format", "json"])

        self.assertEqual(code, 1)  # 存在 high 级发现
        payload = json.loads(out)
        self.assertEqual(payload["stats"]["findings"], 4)
        self.assertEqual(len(payload["findings"]), 4)
        self.assertEqual(
            {f["vuln_type"] for f in payload["findings"]},
            {"SQLI", "CMDI", "PATH", "XSS"},
        )
        # /safe 的参数化查询是负例
        self.assertNotIn("safe", [f["flow"] for f in payload["findings"]])

    def test_exit_zero_forces_return_code_0(self):
        examples = Path(__file__).resolve().parents[1] / "examples" / "vuln_flask"
        code, out, _ = run_cli(["scan", str(examples), "--format", "json", "--exit-zero"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["stats"]["findings"], 4)

    def test_sarif_output(self):
        examples = Path(__file__).resolve().parents[1] / "examples" / "vuln_flask"
        code, out, _ = run_cli(["scan", str(examples), "--format", "sarif"])

        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["version"], "2.1.0")
        results = payload["runs"][0]["results"]
        self.assertEqual(len(results), 4)
        self.assertEqual(
            {r["ruleId"] for r in results}, {"SQLI", "CMDI", "PATH", "XSS"}
        )
        self.assertTrue(all(r["locations"] for r in results))

    def test_invalid_rules_file_returns_2_without_traceback(self):
        examples = Path(__file__).resolve().parents[1] / "examples" / "vuln_flask"
        code, out, err = run_cli(
            ["scan", str(examples), "--rules", "missing_rules.yaml", "--exit-zero"]
        )
        self.assertEqual(code, 2)
        self.assertIn("规则加载失败", err)
        self.assertNotIn("Traceback", err)

    def test_fail_on_threshold_controls_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "app.py").write_text(
                "from flask import request\n\n\ndef h():\n"
                '    return open("files/" + request.args.get("p")).read()\n',
                encoding="utf-8",
            )
            # PATH 为 medium：默认 --fail-on high 不失败
            code, _, _ = run_cli(["scan", tmp, "--format", "json"])
            self.assertEqual(code, 0)
            code, _, _ = run_cli(["scan", tmp, "--format", "json", "--fail-on", "medium"])
            self.assertEqual(code, 1)

    def test_rules_subcommand_lists_loaded_rules(self):
        code, out, _ = run_cli(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("sources (", out)
        self.assertIn("request.data", out)
        self.assertIn("pickle.loads", out)
        self.assertIn("DESER", out)

        code, out, _ = run_cli(["rules", "--format", "json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertIn("request.args", payload["sources"])
        self.assertTrue(
            any(sink["name"] == "pickle.loads" and sink["vuln_type"] == "DESER" for sink in payload["sinks"])
        )
        self.assertIn("int", payload["sanitizers"])


class CfgCliTest(unittest.TestCase):
    def test_cfg_json_lists_example_functions(self):
        examples = Path(__file__).resolve().parents[1] / "examples" / "vuln_flask"
        code, out, _ = run_cli(["cfg", str(examples), "--format", "json"])

        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["tool"]["stage"], "M1")
        self.assertEqual(len(payload["functions"]), 6)
        search = next(f for f in payload["functions"] if f["qualname"] == "search")
        self.assertEqual(search["entry"], 0)
        self.assertEqual(search["unreachable"], [])
        # search 是线性函数：只有顺序边和 return 边；6 个块（entry+4+exit）
        self.assertEqual({e["kind"] for e in search["edges"]}, {"fall", "return"})
        self.assertEqual(len(search["blocks"]), 6)

    def test_cfg_dot_outputs_graph(self):
        examples = Path(__file__).resolve().parents[1] / "examples" / "vuln_flask"
        code, out, _ = run_cli(["cfg", str(examples), "--dot", "--function", "search"])

        self.assertEqual(code, 0)
        self.assertIn("digraph pytaint_cfg {", out)
        self.assertIn("cluster_0", out)
        self.assertIn("->", out)
        self.assertIn('label="exit"', out)

    def test_cfg_function_filter_miss_returns_2(self):
        examples = Path(__file__).resolve().parents[1] / "examples" / "vuln_flask"
        code, _, err = run_cli(["cfg", str(examples), "--function", "no_such_fn"])
        self.assertEqual(code, 2)
        self.assertIn("找不到函数", err)

    def test_cfg_out_into_missing_directory_returns_2(self):
        examples = Path(__file__).resolve().parents[1] / "examples" / "vuln_flask"
        code, _, err = run_cli(
            [
                "cfg",
                str(examples),
                "--dot",
                "--out",
                "definitely_missing_dir/cfg.dot",
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("无法写入", err)


if __name__ == "__main__":
    unittest.main()
