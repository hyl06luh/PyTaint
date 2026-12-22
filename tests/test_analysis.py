import textwrap
import tempfile
import unittest
from pathlib import Path

from pytaint.analysis.intra import analyze_project
from pytaint.frontend.cfg import build_cfgs
from pytaint.frontend.parser import scan_path

EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "vuln_flask"


def analyze_source(source: str):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp, "m.py")
        path.write_text(textwrap.dedent(source), encoding="utf-8")
        index = scan_path(path)
        return analyze_project(index, build_cfgs(index))


def source_line_of(source: str, needle: str) -> int:
    """返回 needle 在（dedent 后）源码中的 1-based 行号。"""
    for lineno, line in enumerate(textwrap.dedent(source).splitlines(), 1):
        if needle in line:
            return lineno
    raise AssertionError(f"source 中找不到: {needle}")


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


class InterproceduralTest(unittest.TestCase):
    def test_import_alias_resolves_to_sink(self):
        findings = analyze_source(
            """
            from os import system as run_cmd
            from flask import request

            def h():
                run_cmd(request.args.get("c"))
            """
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].sink, "os.system")
        self.assertEqual(findings[0].vuln_type, "CMDI")

    def test_module_alias_resolves_to_sink(self):
        findings = analyze_source(
            """
            import subprocess as sp
            from flask import request

            def h():
                sp.run(request.args.get("c"), shell=True)
            """
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].sink, "subprocess.run")

    def test_chained_call_leaf_matches_sink(self):
        findings = analyze_source(
            """
            from flask import request

            def h(get_conn):
                get_conn().cursor().execute(f"... {request.args.get('q')}")
            """
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "SQLI")

    def test_internal_return_propagates_to_caller_sink(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def read_cmd():
                return request.args.get("c")

            def h():
                os.system(read_cmd())
            """
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")
        self.assertTrue(findings[0].source_site.startswith("m.py:"), findings[0].flow)

    def test_tainted_argument_reaches_callee_sink(self):
        source = """
            import os
            from flask import request

            def run(cmd):
                os.system(cmd)

            def handle():
                run(request.args.get("c"))
            """
        findings = analyze_source(source)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.sink, "os.system")
        # 发现归位到 callee 内的 sink 行；source 与调用点同行
        self.assertEqual(finding.line, source_line_of(source, "os.system(cmd)"))
        self.assertEqual(
            finding.source_site, f"m.py:{source_line_of(source, 'run(request.args.get')}"
        )
        self.assertIn("(run)", finding.flow)
        self.assertIn("(os.system)", finding.flow)

    def test_callee_sanitizes_parameter_without_false_positive(self):
        findings = analyze_source(
            """
            import os
            from flask import escape, request

            def run(cmd):
                cmd = escape(cmd)
                os.system(cmd)

            def handle():
                run(request.args.get("c"))
            """
        )
        # 参数在 callee 内被净化：摘要不得记录 param -> sink
        self.assertEqual(findings, [])

    def test_plain_function_parameter_named_self_is_seeded(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def helper(self):
                os.system(self)

            def h():
                helper(request.args.get("c"))
            """
        )
        # 普通函数的 self 参数不跳过，位置参数映射不能错位
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")

    def test_method_call_name_does_not_shadow_internal_function(self):
        findings = analyze_source(
            """
            from flask import request

            def read(path):
                return open(path).read()

            def h():
                return read(request.args.get("p"))
            """
        )
        # open(path).read() 的 .read() 不能把接收者 open(path) 吞掉
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "PATH")

    def test_kwarg_expression_sink_is_still_checked(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def run(cmd=None):
                return cmd

            def handle():
                run(cmd=os.system(request.args.get("c")))
            """
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")

    def test_transitive_two_hop_summary(self):
        source = """
            import os
            from flask import request

            def run(cmd):
                os.system(cmd)

            def middle(cmd):
                run(cmd)

            def handle():
                middle(request.args.get("c"))
            """
        findings = analyze_source(source)
        self.assertEqual(len(findings), 1)
        # 发现应归位到 run 内部的 sink 行（而非 middle/handle 的调用行）
        self.assertEqual(findings[0].line, source_line_of(source, "os.system(cmd)"))
        self.assertIn("middle", findings[0].flow)

    def test_keyword_argument_maps_to_parameter(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def run(cmd=None):
                os.system(cmd)

            def handle():
                run(cmd=request.args.get("c"))
            """
        )
        # M4：关键字实参按形参名映射到摘要参数下标
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")

    def test_hop_chain_records_intermediate_assignments(self):
        source = """
            import os
            from flask import request

            def h():
                q = request.args.get("q")
                a = q
                b = "prefix-" + a
                os.system(b)
            """
        findings = analyze_source(source)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        q_line = source_line_of(source, 'q = request.args.get')
        a_line = source_line_of(source, "a = q")
        b_line = source_line_of(source, 'b = "prefix-"')
        sink_line = source_line_of(source, "os.system(b)")

        self.assertEqual(finding.hops[0], f"m.py:{q_line}")
        self.assertEqual(finding.hops[1], f"m.py:{a_line}")
        self.assertEqual(finding.hops[2], f"m.py:{b_line}")
        self.assertEqual(finding.hops[-1], f"m.py:{sink_line}")
        self.assertIn(f"m.py:{a_line}", finding.flow)
        self.assertIn(f"m.py:{b_line}", finding.flow)

    def test_hop_chain_is_capped_at_eight_sites(self):
        source = """
            import os
            from flask import request

            def h():
                v0 = request.args.get("c")
                v1 = v0
                v2 = v1
                v3 = v2
                v4 = v3
                v5 = v4
                v6 = v5
                v7 = v6
                v8 = v7
                v9 = v8
                os.system(v9)
            """
        findings = analyze_source(source)
        self.assertEqual(len(findings), 1)
        hops = findings[0].hops
        self.assertLessEqual(len(hops), 8)
        self.assertEqual(hops[0], f"m.py:{source_line_of(source, 'v0 = request.args.get')}")
        self.assertEqual(hops[-1], f"m.py:{source_line_of(source, 'os.system(v9)')}")


class ReceiverTaintTest(unittest.TestCase):
    def test_constructor_taint_reaches_method_self_sink(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            class Runner:
                def __init__(self, cmd):
                    self.cmd = cmd

                def run(self):
                    os.system(self.cmd)

            def h():
                runner = Runner(request.args.get("c"))
                runner.run()
            """
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")
        self.assertIn("run", findings[0].flow)

    def test_method_returns_receiver_attribute(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            class Box:
                def __init__(self, value):
                    self.value = value

                def get(self):
                    return self.value

            def h():
                box = Box(request.args.get("c"))
                os.system(box.get())
            """
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")

    def test_receiver_sinks_compose_through_self_helper(self):
        source = """
            import os
            from flask import request

            class Outer:
                def inner(self):
                    os.system(self.cmd)

                def run(self):
                    self.inner()

            def h():
                outer = Outer(request.args.get("c"))
                outer.run()
            """
        findings = analyze_source(source)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")
        # sink 归位到 inner 内的 os.system 行；flow 记录最外层调用点
        self.assertEqual(findings[0].line, source_line_of(source, "os.system(self.cmd)"))
        self.assertIn("(run)", findings[0].flow)

    def test_untainted_receiver_does_not_report(self):
        findings = analyze_source(
            """
            import os

            class Runner:
                def __init__(self, cmd):
                    self.cmd = cmd

                def run(self):
                    os.system(self.cmd)

            def h():
                runner = Runner("ls -l")
                runner.run()
            """
        )
        self.assertEqual(findings, [])

    def test_staticmethod_parameter_named_self_is_normal_param(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            class Tools:
                @staticmethod
                def run(self):
                    os.system(self)

            def h():
                Tools.run(request.args.get("c"))
            """
        )
        # @staticmethod 首参不接收实例：名为 self 也按普通参数参与摘要
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")


class FieldSensitivityTest(unittest.TestCase):
    def test_sibling_attributes_are_isolated(self):
        source = """
            import os
            from flask import request

            class Holder:
                pass

            def h():
                obj = Holder()
                obj.safe = "ok"
                obj.cmd = request.args.get("c")
                os.system(obj.safe)
                os.system(obj.cmd)
            """
        findings = analyze_source(source)
        # M11：写 obj.cmd 不再污染 obj.safe，只有 cmd 行报告
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")
        self.assertEqual(findings[0].line, source_line_of(source, "os.system(obj.cmd)"))

    def test_constant_subscripts_are_isolated(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def h():
                data = {}
                data["safe"] = "ok"
                data["cmd"] = request.args.get("c")
                os.system(data["safe"])
                os.system(data["cmd"])
            """
        )
        # 常量下标同样按访问路径区分；仅 cmd 键触发
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")

    def test_attribute_reassignment_kills_taint(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            class Holder:
                pass

            def h():
                obj = Holder()
                obj.cmd = request.args.get("c")
                obj.cmd = "ls"
                os.system(obj.cmd)
            """
        )
        # 访问路径级强更新：常量赋值 kill 该字段污点
        self.assertEqual(findings, [])

    def test_rebinding_base_clears_field_paths(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            class Holder:
                pass

            def h():
                obj = Holder()
                obj.cmd = request.args.get("c")
                obj = Holder()
                os.system(obj.cmd)
            """
        )
        # 重绑变量后旧对象的字段路径不再可达
        self.assertEqual(findings, [])

    def test_whole_object_read_includes_field_taint(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def h():
                data = {}
                data["cmd"] = request.args.get("c")
                payload = data
                os.system(payload)
            """
        )
        # soundness 兜底：读整个对象时包含其字段污点
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")

    def test_dynamic_subscript_falls_back_to_container_approximation(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def h(i):
                data = {}
                data[i] = request.args.get("c")
                os.system(data["whatever"])
            """
        )
        # 动态下标无法定位字段：退回容器级近似（合并到基础变量），宁误报不漏报
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")

    def test_source_attribute_subscript_is_supported(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def h():
                q = request.args["q"]
                os.system(q)
            """
        )
        # 字段敏感读取不破坏以 source 属性为根的下标链
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")
        self.assertIn("request.args", findings[0].source_kind)

    def test_augmented_attribute_assignment_keeps_taint(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            class Holder:
                pass

            def h():
                obj = Holder()
                obj.cmd = request.args.get("c")
                obj.cmd += " --flag"
                os.system(obj.cmd)
            """
        )
        # `obj.cmd += ...` 必须保留该字段既有污点
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")

    def test_del_field_clears_taint(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            class Holder:
                pass

            def h():
                obj = Holder()
                obj.cmd = request.args.get("c")
                del obj.cmd
                os.system(obj.cmd)
            """
        )
        self.assertEqual(findings, [])

    def test_nested_attribute_paths_are_isolated(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            class Inner:
                pass

            class Outer:
                pass

            def h():
                outer = Outer()
                outer.inner = Inner()
                outer.inner.safe = "ok"
                outer.inner.cmd = request.args.get("c")
                os.system(outer.inner.safe)
                os.system(outer.inner.cmd)
            """
        )
        # 多级属性路径按完整路径区分
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")

    def test_field_taint_flows_through_internal_call(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def leaker(data):
                os.system(data["cmd"])

            def h():
                payload = {}
                payload["safe"] = "ok"
                payload["cmd"] = request.args.get("c")
                leaker(payload["safe"])
                leaker(payload["cmd"])
            """
        )
        # 传字段作为实参：只有受污染字段触发 callee 内 sink
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")
        self.assertIn("(leaker)", findings[0].flow)

    def test_self_attributes_are_isolated_within_method(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            class Runner:
                def run(self):
                    self.safe = "ok"
                    self.cmd = request.args.get("c")
                    os.system(self.safe)
                    os.system(self.cmd)
            """
        )
        # 具体 source 落到 self.cmd 路径：方法内 self.safe 不再被连带污染
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")


class LiteralAndUnpackTest(unittest.TestCase):
    def test_tuple_unpack_literal_rhs_is_element_wise(self):
        source = """
            import os
            from flask import request

            def h():
                q = request.args.get("q")
                a, b = "safe", q
                os.system(a)
                os.system(b)
            """
        findings = analyze_source(source)
        # M12：字面量元组解包逐元素落位，安全字面量不再连带污点
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, source_line_of(source, "os.system(b)"))

    def test_swap_unpack_evaluates_rhs_before_writing(self):
        source = """
            import os
            from flask import request

            def h():
                a = request.args.get("q")
                b = "ok"
                a, b = b, a
                os.system(a)
                os.system(b)
            """
        findings = analyze_source(source)
        # `a, b = b, a`：右侧先整体求值再写目标，污点应落在 b
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, source_line_of(source, "os.system(b)"))

    def test_dict_literal_constant_keys_are_isolated(self):
        source = """
            import os
            from flask import request

            def h():
                q = request.args.get("q")
                d = {"safe": "ok", "cmd": q}
                os.system(d["safe"])
                os.system(d["cmd"])
            """
        findings = analyze_source(source)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, source_line_of(source, 'os.system(d["cmd"])'))

    def test_list_literal_constant_indices_are_isolated(self):
        source = """
            import os
            from flask import request

            def h():
                q = request.args.get("q")
                lst = ["ok", q]
                os.system(lst[0])
                os.system(lst[1])
            """
        findings = analyze_source(source)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, source_line_of(source, "os.system(lst[1])"))

    def test_nested_dict_literal_is_isolated(self):
        source = """
            import os
            from flask import request

            def h():
                q = request.args.get("q")
                d = {"inner": {"safe": "ok", "cmd": q}}
                os.system(d["inner"]["safe"])
                os.system(d["inner"]["cmd"])
            """
        findings = analyze_source(source)
        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0].line, source_line_of(source, 'os.system(d["inner"]["cmd"])')
        )

    def test_unpack_from_variable_uses_index_fields(self):
        source = """
            import os
            from flask import request

            def h():
                pair = ("ok", request.args.get("q"))
                first, second = pair
                os.system(first)
                os.system(second)
            """
        findings = analyze_source(source)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, source_line_of(source, "os.system(second)"))

    def test_dict_literal_dynamic_key_falls_back_to_container(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def h(key):
                q = request.args.get("q")
                d = {key: q}
                os.system(d["safe"])
            """
        )
        # 非恒定键无法定位字段：退回基础变量（保守）
        self.assertEqual(len(findings), 1)

    def test_dict_literal_spread_falls_back_to_container(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def h():
                d = {**request.args, "safe": "ok"}
                os.system(d["safe"])
            """
        )
        # ** 展开的内容未知：污点记在基础变量上（保守）
        self.assertEqual(len(findings), 1)

    def test_chained_assignment_shares_literal_fields(self):
        source = """
            import os
            from flask import request

            def h():
                q = request.args.get("q")
                a = b = ("ok", q)
                os.system(a[0])
                os.system(b[1])
            """
        findings = analyze_source(source)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, source_line_of(source, "os.system(b[1])"))

    def test_starred_unpack_literal_is_element_wise(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def h():
                first, *rest = ("ok", request.args.get("q"))
                os.system(first)
            """
        )
        # M14：星号解包按前缀 / 剩余并集 / 后缀逐元素落位，first 为干净常量
        self.assertEqual(findings, [])

    def test_literal_element_expressions_are_still_evaluated(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def h():
                d = {"cmd": os.system(request.args.get("q"))}
            """
        )
        # 字面量字段化不能跳过元素表达式里的 sink 检查
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")

    def test_annotated_assignment_dict_literal(self):
        source = """
            import os
            from flask import request

            def h():
                q = request.args.get("q")
                d: dict = {"safe": "ok", "cmd": q}
                os.system(d["safe"])
                os.system(d["cmd"])
            """
        findings = analyze_source(source)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, source_line_of(source, 'os.system(d["cmd"])'))

    def test_unpack_into_attribute_targets(self):
        source = """
            import os
            from flask import request

            class Holder:
                pass

            def h():
                obj = Holder()
                obj.safe, obj.cmd = "ok", request.args.get("q")
                os.system(obj.safe)
                os.system(obj.cmd)
            """
        findings = analyze_source(source)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, source_line_of(source, "os.system(obj.cmd)"))

    def test_negative_index_falls_back_to_container(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def h():
                lst = ["ok", request.args.get("q")]
                os.system(lst[-1])
            """
        )
        # 负下标按动态下标回退：读取整个基础变量，不漏报
        self.assertEqual(len(findings), 1)

    def test_dict_field_reassignment_kills_literal_taint(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def h():
                d = {"cmd": request.args.get("q")}
                d["cmd"] = "ls"
                os.system(d["cmd"])
            """
        )
        self.assertEqual(findings, [])

    def test_dict_whole_read_includes_literal_field_taint(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def h():
                d = {"safe": "ok", "cmd": request.args.get("q")}
                os.system(d)
            """
        )
        self.assertEqual(len(findings), 1)


class WebEntryCoverageTest(unittest.TestCase):
    def test_get_json_call_is_source(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def h():
                data = request.get_json()
                os.system(data["cmd"])
            """
        )
        # M13：直接请求方法调用 request.get_json() 是 source
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")
        self.assertIn("request.get_json", findings[0].source_kind)

    def test_get_data_call_is_source(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def h():
                os.system(request.get_data())
            """
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")

    def test_request_url_attribute_is_source(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def h():
                q = request.url
                os.system(q)
            """
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")
        self.assertIn("request.url", findings[0].source_kind)

    def test_flask_route_param_is_source(self):
        findings = analyze_source(
            """
            import os
            from flask import Flask

            app = Flask(__name__)

            @app.route("/run/<name>")
            def run(name):
                os.system("echo " + name)
            """
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")
        self.assertIn("request.view_args.name", findings[0].source_kind)

    def test_flask_int_route_converter_is_not_string_source(self):
        findings = analyze_source(
            """
            import os
            from flask import Flask

            app = Flask(__name__)

            @app.route("/item/<int:item_id>")
            def item(item_id):
                os.system("echo %d" % item_id)
            """
        )
        # int 转换器把取值约束为数字，不播种为字符串污点源
        self.assertEqual(findings, [])

    def test_route_param_flows_through_internal_call(self):
        findings = analyze_source(
            """
            import os
            from flask import Flask

            app = Flask(__name__)

            def run_cmd(cmd):
                os.system(cmd)

            @app.route("/go/<cmd>")
            def go(cmd):
                run_cmd(cmd)
            """
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")
        self.assertIn("request.view_args.cmd", findings[0].source_kind)

    def test_django_route_param_is_source(self):
        findings = analyze_source(
            """
            import os
            from django.urls import path

            urlpatterns = [path("hello/<name>/", views.greet)]

            def greet(name):
                os.system("echo " + name)
            """
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")
        self.assertIn("request.view_args.name", findings[0].source_kind)


class M14ImprovementsTest(unittest.TestCase):
    def test_self_method_resolution_prefers_same_class(self):
        source = """
            import os
            from flask import request

            class Safe:
                def helper(self, arg):
                    return arg

                def go(self, arg):
                    self.helper(arg)

            class Danger:
                def helper(self, arg):
                    os.system(arg)

            def h():
                s = Safe()
                s.go(request.args.get("c"))
                d = Danger()
                d.helper(request.args.get("d"))
            """
        findings = analyze_source(source)
        # Safe.go 的 self.helper 只解析到 Safe.helper，不再继承 Danger.helper 的 sink
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, source_line_of(source, "os.system(arg)"))
        self.assertEqual(findings[0].source_kind, "request.args.get")

    def test_starred_unpack_prefix_and_rest(self):
        source = """
            import os
            from flask import request

            def h():
                q = request.args.get("q")
                first, *rest = ("ok", q)
                os.system(first)
                os.system(rest)
            """
        findings = analyze_source(source)
        # 前缀元素干净；星号目标拿到剩余元素的并集
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, source_line_of(source, "os.system(rest)"))

    def test_starred_unpack_suffix(self):
        source = """
            import os
            from flask import request

            def h():
                q = request.args.get("q")
                *head, last = (q, "ok")
                os.system(last)
                os.system(head)
            """
        findings = analyze_source(source)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, source_line_of(source, "os.system(head)"))

    def test_len_of_tainted_value_is_not_tainted(self):
        findings = analyze_source(
            """
            import os
            from flask import request

            def h():
                q = request.args.get("q")
                n = len(q)
                os.system("echo %d" % n)
            """
        )
        # len 返回长度（非字符串、不受输入内容控制），不传播污点
        self.assertEqual(findings, [])


class DeserRuleTest(unittest.TestCase):
    def test_pickle_loads_on_request_data(self):
        findings = analyze_source(
            """
            import pickle
            from flask import request

            def h():
                return pickle.loads(request.data)
            """
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "DESER")
        self.assertEqual(findings[0].cwe, "CWE-502")
        self.assertTrue(findings[0].sink.endswith("pickle.loads"))


if __name__ == "__main__":
    unittest.main()
