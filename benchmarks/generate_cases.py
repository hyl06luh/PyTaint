"""生成 benchmarks/cases 的 40 个标注用例（确定性、可重复）。

用法：``python benchmarks/generate_cases.py``
每个用例目录包含 ``app.py`` 与 ``expected.jsonl``；标注行号由代码内标记
自动计算，避免手写行号漂移。
"""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

CASES_DIR = Path(__file__).resolve().parent / "cases"

# 28 个正例 + 12 个负例；命名体现“类型_形态”
CASES = [
    {
        "name": "sqli_fstring",
        "code": """
            from flask import request

            def h(cur):
                q = request.args.get("q")
                cur.execute(f"SELECT * FROM t WHERE a = '{q}'")
        """,
        "expect": [{"marker": "cur.execute(f", "type": "SQLI", "sink": "execute"}],
    },
    {
        "name": "sqli_concat",
        "code": """
            from flask import request

            def h(cur):
                q = request.args.get("q")
                cur.execute("SELECT * FROM t WHERE a = '" + q + "'")
        """,
        "expect": [{"marker": "cur.execute(\"SELECT", "type": "SQLI", "sink": "execute"}],
    },
    {
        "name": "sqli_percent",
        "code": """
            from flask import request

            def h(cur):
                q = request.args.get("q")
                cur.execute("SELECT * FROM t WHERE a = '%s'" % q)
        """,
        "expect": [{"marker": "cur.execute(\"SELECT", "type": "SQLI", "sink": "execute"}],
    },
    {
        "name": "sqli_format",
        "code": """
            from flask import request

            def h(cur):
                q = request.args.get("q")
                cur.execute("SELECT * FROM t WHERE a = '{}'".format(q))
        """,
        "expect": [{"marker": "cur.execute(\"SELECT", "type": "SQLI", "sink": "execute"}],
    },
    {
        "name": "sqli_cross_function",
        "code": """
            from flask import request

            def query(cur, q):
                cur.execute("SELECT * FROM t WHERE a = '" + q + "'")

            def h(cur):
                query(cur, request.args.get("q"))
        """,
        "expect": [{"marker": "cur.execute(\"SELECT", "type": "SQLI", "sink": "execute"}],
    },
    {
        "name": "sqli_return_helper",
        "code": """
            from flask import request

            def read_q():
                return request.args.get("q")

            def h(cur):
                cur.execute("SELECT * FROM t WHERE a = '" + read_q() + "'")
        """,
        "expect": [{"marker": "cur.execute(\"SELECT", "type": "SQLI", "sink": "execute"}],
    },
    {
        "name": "sqli_loop_accum",
        "code": """
            from flask import request

            def h(cur):
                q = request.args.get("q")
                sql = "SELECT * FROM t WHERE a IN ("
                for i in range(2):
                    sql += "'" + q + "',"
                cur.execute(sql)
        """,
        "expect": [{"marker": "cur.execute(sql)", "type": "SQLI", "sink": "execute"}],
    },
    {
        "name": "sqli_container_dict",
        "code": """
            from flask import request

            def h(cur):
                params = {}
                params["q"] = request.args.get("q")
                cur.execute("SELECT * FROM t WHERE a = '" + params["q"] + "'")
        """,
        "expect": [{"marker": "cur.execute(\"SELECT", "type": "SQLI", "sink": "execute"}],
    },
    {
        "name": "sqli_list_index",
        "code": """
            from flask import request

            def h(cur):
                values = request.args.getlist("q")
                cur.execute("SELECT * FROM t WHERE a = '" + values[0] + "'")
        """,
        "expect": [{"marker": "cur.execute(\"SELECT", "type": "SQLI", "sink": "execute"}],
    },
    {
        "name": "sqli_kwargs_helper",
        "code": """
            from flask import request

            def run_sql(cur, sql):
                cur.execute(sql)

            def h(cur):
                run_sql(cur, sql=request.args.get("q"))
        """,
        "expect": [{"marker": "cur.execute(sql)", "type": "SQLI", "sink": "execute"}],
    },
    {
        "name": "cmdi_system_concat",
        "code": """
            import os

            from flask import request

            def h():
                host = request.args.get("host")
                os.system("ping -c 1 " + host)
        """,
        "expect": [{"marker": "os.system(", "type": "CMDI", "sink": "os.system"}],
    },
    {
        "name": "cmdi_popen",
        "code": """
            import os

            from flask import request

            def h():
                name = request.args.get("name")
                os.popen("echo " + name)
        """,
        "expect": [{"marker": "os.popen(", "type": "CMDI", "sink": "os.popen"}],
    },
    {
        "name": "cmdi_subprocess_run",
        "code": """
            import subprocess

            from flask import request

            def h():
                host = request.args.get("host")
                subprocess.run("ping " + host, shell=True)
        """,
        "expect": [{"marker": "subprocess.run(", "type": "CMDI", "sink": "subprocess.run"}],
    },
    {
        "name": "cmdi_subprocess_list",
        "code": """
            import subprocess

            from flask import request

            def h():
                host = request.args.get("host")
                subprocess.run(["ping", host], shell=True)
        """,
        "expect": [{"marker": "subprocess.run([", "type": "CMDI", "sink": "subprocess.run"}],
    },
    {
        "name": "cmdi_cross_function",
        "code": """
            import os

            from flask import request

            def run(cmd):
                os.system(cmd)

            def h():
                run(request.args.get("c"))
        """,
        "expect": [{"marker": "os.system(cmd)", "type": "CMDI", "sink": "os.system"}],
    },
    {
        "name": "cmdi_kwargs",
        "code": """
            import os

            from flask import request

            def run(cmd=None):
                os.system(cmd)

            def h():
                run(cmd=request.args.get("c"))
        """,
        "expect": [{"marker": "os.system(cmd)", "type": "CMDI", "sink": "os.system"}],
    },
    {
        "name": "cmdi_alias_import",
        "code": """
            from os import system as run_cmd

            from flask import request

            def h():
                run_cmd(request.args.get("c"))
        """,
        "expect": [{"marker": "run_cmd(", "type": "CMDI", "sink": "os.system"}],
    },
    {
        "name": "cmdi_check_output",
        "code": """
            import subprocess

            from flask import request

            def h():
                path = request.args.get("p")
                subprocess.check_output("ls " + path, shell=True)
        """,
        "expect": [{"marker": "subprocess.check_output(", "type": "CMDI", "sink": "subprocess.check_output"}],
    },
    {
        "name": "cmdi_return_to_sink",
        "code": """
            import os

            from flask import request

            def build():
                return "ping -c 1 " + request.args.get("host")

            def h():
                os.system(build())
        """,
        "expect": [{"marker": "os.system(build())", "type": "CMDI", "sink": "os.system"}],
    },
    {
        "name": "path_open_join",
        "code": """
            import os

            from flask import request

            def h():
                name = request.args.get("name")
                return open(os.path.join("files", name)).read()
        """,
        "expect": [{"marker": "open(os.path.join", "type": "PATH", "sink": "open"}],
    },
    {
        "name": "path_open_concat",
        "code": """
            from flask import request

            def h():
                name = request.args.get("name")
                return open("files/" + name).read()
        """,
        "expect": [{"marker": "open(\"files/\"", "type": "PATH", "sink": "open"}],
    },
    {
        "name": "path_cross_function",
        "code": """
            from flask import request

            def read(path):
                return open(path).read()

            def h():
                return read(request.args.get("p"))
        """,
        "expect": [{"marker": "open(path)", "type": "PATH", "sink": "open"}],
    },
    {
        "name": "xss_render_concat",
        "code": """
            from flask import render_template_string, request

            def h():
                name = request.args.get("name")
                return render_template_string("<h1>" + name + "</h1>")
        """,
        "expect": [{"marker": "render_template_string(", "type": "XSS", "sink": "render_template_string"}],
    },
    {
        "name": "xss_mark_safe",
        "code": """
            from django.utils.safestring import mark_safe
            from flask import request

            def h():
                return mark_safe(request.GET.get("name"))
        """,
        "expect": [{"marker": "mark_safe(", "type": "XSS", "sink": "mark_safe"}],
    },
    {
        "name": "xss_cross_function_return",
        "code": """
            from flask import render_template_string, request

            def render(name):
                return render_template_string("<h1>" + name + "</h1>")

            def h():
                return render(request.args.get("name"))
        """,
        "expect": [{"marker": "render_template_string(", "type": "XSS", "sink": "render_template_string"}],
    },
    {
        "name": "code_eval",
        "code": """
            from flask import request

            def h():
                return eval(request.args.get("expr"))
        """,
        "expect": [{"marker": "eval(", "type": "CODE", "sink": "eval"}],
    },
    {
        "name": "code_exec_concat",
        "code": """
            from flask import request

            def h():
                value = request.args.get("v")
                exec("print(" + value + ")")
        """,
        "expect": [{"marker": "exec(", "type": "CODE", "sink": "exec"}],
    },
    {
        "name": "sqli_executemany",
        "code": """
            from flask import request

            def h(cur):
                q = request.args.get("q")
                cur.executemany("INSERT INTO t VALUES ('" + q + "')")
        """,
        "expect": [{"marker": "cur.executemany(", "type": "SQLI", "sink": "executemany"}],
    },
    {
        "name": "neg_parameterized",
        "code": """
            from flask import request

            def h(cur):
                q = request.args.get("q")
                cur.execute("SELECT * FROM t WHERE a = ?", (q,))
        """,
        "expect": [{"marker": "cur.execute(", "should_report": False, "note": "参数化查询"}],
    },
    {
        "name": "neg_int_sanitizer",
        "code": """
            import os

            from flask import request

            def h():
                port = int(request.args.get("port"))
                os.system("ping -p " + str(port))
        """,
        "expect": [{"marker": "os.system(", "should_report": False, "note": "int 净化"}],
    },
    {
        "name": "neg_escape_sanitizer",
        "code": """
            from flask import escape, render_template_string, request

            def h():
                name = request.args.get("name")
                return render_template_string("<h1>" + escape(name) + "</h1>")
        """,
        "expect": [{"marker": "render_template_string(", "should_report": False, "note": "escape 净化"}],
    },
    {
        "name": "neg_shlex_quote",
        "code": """
            import os
            import shlex

            from flask import request

            def h():
                name = request.args.get("name")
                os.system("echo " + shlex.quote(name))
        """,
        "expect": [{"marker": "os.system(", "should_report": False, "note": "shlex.quote 净化"}],
    },
    {
        "name": "neg_basename",
        "code": """
            import os

            from flask import request

            def h():
                name = request.args.get("name")
                return open(os.path.join("files", os.path.basename(name))).read()
        """,
        "expect": [{"marker": "open(os.path.join", "should_report": False, "note": "basename 净化"}],
    },
    {
        "name": "neg_constant_sink",
        "code": """
            import os

            def h():
                os.system("ls -l")
        """,
        "expect": [{"marker": "os.system(", "should_report": False, "note": "常量参数"}],
    },
    {
        "name": "neg_unrelated_taint",
        "code": """
            import os

            from flask import request

            def h():
                q = request.args.get("q")
                os.system("ls -l")
                return q
        """,
        "expect": [{"marker": "os.system(", "should_report": False, "note": "污点未到达 sink"}],
    },
    {
        "name": "neg_helper_sanitizes",
        "code": """
            import os

            from flask import escape, request

            def run(cmd):
                safe = escape(cmd)
                os.system(safe)

            def h():
                run(request.args.get("c"))
        """,
        "expect": [{"marker": "os.system(safe)", "should_report": False, "note": "callee 内净化"}],
    },
    {
        "name": "neg_overwritten_clean",
        "code": """
            import os

            from flask import request

            def h():
                q = request.args.get("q")
                q = "constant"
                os.system(q)
        """,
        "expect": [{"marker": "os.system(", "should_report": False, "note": "强更新覆盖"}],
    },
    {
        "name": "neg_taint_to_nonsink",
        "code": """
            from flask import request

            def h():
                q = request.args.get("q")
                print(q)
                return q
        """,
        "expect": [],
    },
    {
        "name": "neg_clean_function",
        "code": """
            def add(a, b):
                return a + b

            def h():
                return add(1, 2)
        """,
        "expect": [],
    },
    {
        "name": "neg_django_clean_view",
        "code": """
            from django.urls import path
            from django.utils.html import escape

            def view(request):
                name = request.GET.get("name")
                return escape(name)

            urlpatterns = [
                path("hello/", view),
            ]
        """,
        "expect": [],
    },
]


def build_case(spec: dict) -> None:
    case_dir = CASES_DIR / spec["name"]
    case_dir.mkdir(parents=True, exist_ok=True)
    code = textwrap.dedent(spec["code"]).strip() + "\n"
    (case_dir / "app.py").write_text(code, encoding="utf-8")

    lines = code.splitlines()
    records = []
    for expectation in spec.get("expect", []):
        marker = expectation["marker"]
        try:
            lineno = next(i for i, line in enumerate(lines, 1) if marker in line)
        except StopIteration as exc:  # 生成器自身的错误要尽早暴露
            raise ValueError(f"{spec['name']}: 找不到标记 {marker!r}") from exc
        records.append(
            {
                "file": "app.py",
                "line": lineno,
                "type": expectation.get("type", ""),
                "sink": expectation.get("sink", ""),
                "should_report": expectation.get("should_report", True),
                **({"note": expectation["note"]} if "note" in expectation else {}),
            }
        )
    payload = "\n".join(json.dumps(record, ensure_ascii=False) for record in records)
    (case_dir / "expected.jsonl").write_text(payload + ("\n" if payload else ""), encoding="utf-8")


def main() -> None:
    for spec in CASES:
        build_case(spec)
    print(f"generated {len(CASES)} cases under {CASES_DIR}")


if __name__ == "__main__":
    main()
