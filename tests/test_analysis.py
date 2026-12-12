import textwrap
import tempfile
import unittest
from pathlib import Path

from pytaint.analysis.intra import analyze_function, analyze_project
from pytaint.frontend.cfg import build_cfg, build_cfgs
from pytaint.frontend.parser import scan_path

EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "vuln_flask"


def analyze_source(source: str):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp, "m.py")
        path.write_text(textwrap.dedent(source), encoding="utf-8")
        index = scan_path(path)
        cfgs = build_cfgs(index)
        findings = []
        for cfg in cfgs:
            findings.extend(analyze_function(cfg))
        return findings


class IntraproceduralTaintTest(unittest.TestCase):
    def test_direct_sqli_via_concat_and_fstring(self):
        findings = analyze_source(
            """
            from flask import request

            def search(conn):
                q = request.args.get("q")
                cur = conn.cursor()
                cur.execute("SELECT * FROM t WHERE a = '" + q + "'")

            def search2(conn):
                q = request.args.get("q")
                cur = conn.cursor()
                cur.execute(f"SELECT * FROM t WHERE a = '{q}'")
            """
        )
        self.assertEqual(len(findings), 2)
        for finding in findings:
            self.assertEqual(finding.vuln_type, "SQLI")
            self.assertEqual(finding.severity, "high")
            self.assertEqual(finding.cwe, "CWE-89")
            self.assertTrue(finding.sink.endswith("execute"), finding.sink)
            self.assertIn("request.args", finding.source_kind)

    def test_sanitizer_int_kills_taint(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def ping():
                port = int(request.args.get("port"))
                os.system("ping -p " + str(port))
            """
        )
        self.assertEqual(findings, [])

    def test_sanitizer_escape_kills_xss(self):
        findings = analyze_source(
            """
            from flask import escape, render_template_string, request

            def hello():
                name = request.args.get("name")
                return render_template_string("<h1>" + escape(name) + "</h1>")
            """
        )
        self.assertEqual(findings, [])

    def test_container_write_taints_base_variable(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def run():
                args = {}
                args["cmd"] = request.args.get("cmd")
                os.system(args["cmd"])
            """
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")

    def test_parameterized_query_is_negative(self):
        findings = analyze_source(
            """
            from flask import request

            def safe(conn):
                q = request.args.get("q")
                cur = conn.cursor()
                cur.execute("SELECT * FROM t WHERE a = ?", (q,))
            """
        )
        self.assertEqual(findings, [])

    def test_taint_flows_through_loop_back_edge(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def build():
                q = request.args.get("q")
                out = ""
                for _ in range(3):
                    out = out + q
                os.system(out)
            """
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")

    def test_async_for_propagates_taint(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            async def drain(stream):
                async for chunk in stream:
                    data = request.args.get("d") + chunk
                os.system(data)
            """
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")

    def test_findings_deduplicate_per_sink_site_and_source(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def twice():
                a = request.args.get("a")
                b = request.form.get("b")
                os.system(a)
                os.system(a)
                os.system(b)
            """
        )
        # 去重键是 (文件, sink 行号, sink, source)：三行三个 sink 位点各报一条；
        # 不动点迭代不会让同一对 (sink, source) 重复出现
        self.assertEqual(len(findings), 3)
        self.assertEqual(
            len({(f.line, f.source_kind) for f in findings}),
            3,
        )
        self.assertEqual({f.source_kind for f in findings}, {"request.args.get", "request.form.get"})


class ExampleProjectTest(unittest.TestCase):
    def test_example_project_reports_four_paths_and_no_false_positive(self):
        index = scan_path(EXAMPLES)
        findings = analyze_project(index, build_cfgs(index))

        self.assertEqual(len(findings), 4)
        by_type = {f.vuln_type: f for f in findings}
        self.assertEqual(
            set(by_type), {"SQLI", "CMDI", "PATH", "XSS"}
        )
        self.assertEqual(by_type["SQLI"].sink, "cursor.execute")
        self.assertEqual(by_type["PATH"].severity, "medium")
        # 参数化查询的 /safe 视图不得产生告警
        self.assertNotIn("safe", [f.flow for f in findings])


if __name__ == "__main__":
    unittest.main()
