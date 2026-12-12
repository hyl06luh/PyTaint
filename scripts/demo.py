"""PyTaint 演示驱动（M6）。

用法：``python scripts/demo.py``（在仓库任意位置运行均可）。
依次演示：文本扫描 → JSON/hop 链 → SARIF → CFG → 自定义规则 → 评测。
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable


def _run(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        args, cwd=cwd or ROOT, capture_output=True, text=True, encoding="utf-8"
    )


def _section(title: str) -> None:
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


def _pytaint(*args: str) -> subprocess.CompletedProcess:
    return _run([PYTHON, "-m", "pytaint", *args])


def main() -> int:
    _section("1. 扫描示例应用（文本）")
    result = _pytaint("scan", "examples/vuln_flask", "--exit-zero")
    print(result.stdout.strip())

    _section("2. JSON 摘要与 hop 链")
    result = _pytaint("scan", "examples/vuln_flask", "--format", "json", "--exit-zero")
    payload = json.loads(result.stdout)
    print("stats:", payload["stats"])
    for finding in payload["findings"]:
        print(
            f"{finding['vuln_type']:<5} line={finding['line']:<3} "
            f"sink={finding['sink']:<28} hops={len(finding['hops'])}"
        )

    _section("3. SARIF 2.1.0")
    result = _pytaint("scan", "examples/vuln_flask", "--format", "sarif", "--exit-zero")
    sarif = json.loads(result.stdout)
    print("version:", sarif["version"], "results:", len(sarif["runs"][0]["results"]))
    print("rules:", [rule["id"] for rule in sarif["runs"][0]["tool"]["driver"]["rules"]])

    _section("4. 控制流图（DOT 片段）")
    result = _pytaint("cfg", "examples/vuln_flask", "--function", "search", "--dot")
    print("\n".join(result.stdout.splitlines()[:12]))
    print("...（完整 DOT 可用 --out cfg.dot 保存，需 Graphviz 渲染）")

    _section("5. 自定义规则（--rules 扩展默认规则）")
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        (directory / "rules.yaml").write_text(
            "version: 1\n"
            "sinks:\n"
            "  - match: call\n"
            "    name: danger_sink\n"
            "    type: CMDI\n"
            "    severity: high\n"
            "    cwe: CWE-78\n",
            encoding="utf-8",
        )
        app = directory / "app"
        app.mkdir()
        (app / "app.py").write_text(
            "from flask import request\n\n\ndef h():\n"
            "    danger_sink(request.args.get(\"x\"))\n",
            encoding="utf-8",
        )
        result = _pytaint(
            "scan", str(app), "--rules", str(directory / "rules.yaml"), "--exit-zero"
        )
        print(result.stdout.strip())

    _section("6. 评测（40 用例，含消融与基线）")
    with tempfile.TemporaryDirectory() as out:
        result = _run(
            [
                PYTHON,
                "benchmarks/evaluate.py",
                "--ablation",
                "--baselines",
                "--out-dir",
                out,
            ]
        )
        print(result.stdout.strip())
        summary = Path(out) / "summary.md"
        if summary.exists():
            print(f"\n报告已生成：{summary}（演示用临时目录，不覆盖仓库内结果）")

    _section("演示结束：以上输出均来自当前仓库真实运行")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
