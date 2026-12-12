"""命令行入口：``pytaint scan <path>``。"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from pytaint import __version__
from pytaint.analysis.intra import analyze_project
from pytaint.frontend.cfg import build_cfgs
from pytaint.frontend.parser import scan_path
from pytaint.models.rules import default_ruleset, load_ruleset
from pytaint.report.render import render_cfg_dot, render_cfgs, render_scan
from pytaint.report.sarif import render_sarif


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pytaint",
        description="PyTaint：Python Web 静态污点分析器",
    )
    parser.add_argument("--version", action="version", version=f"pytaint {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)
    scan = subparsers.add_parser("scan", help="扫描一个 Python 项目目录或单个 .py 文件")
    scan.add_argument("path", help="待扫描的目录或文件")
    scan.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="输出格式（默认 text；sarif 用于 GitHub Code Scanning）",
    )
    scan.add_argument(
        "--exit-zero",
        action="store_true",
        help="即使发现高危污点路径也让退出码为 0（CI 宽容模式）",
    )
    scan.add_argument(
        "--rules",
        action="append",
        metavar="FILE",
        help="追加/覆盖 YAML 规则文件（可重复；默认使用随包规则）",
    )

    cfg = subparsers.add_parser("cfg", help="构建函数级控制流图（M1）")
    cfg.add_argument("path", help="待扫描的目录或文件")
    cfg.add_argument(
        "--function",
        help="只输出指定函数（按函数名或限定名匹配）",
    )
    cfg.add_argument(
        "--dot",
        action="store_true",
        help="输出 Graphviz DOT（配合 --out 保存为文件）",
    )
    cfg.add_argument("--out", help="DOT 输出文件路径（不指定则打印到 stdout）")
    cfg.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="汇总输出格式（--dot 优先）",
    )
    return parser


def _select_functions(cfgs, wanted: str | None):
    if not wanted:
        return cfgs
    return [
        cfg
        for cfg in cfgs
        if wanted in (cfg.function.name, cfg.function.qualname)
        or cfg.function.qualname.endswith("." + wanted)
    ]


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    target = Path(args.path)
    if not target.exists():
        print(f"错误：路径不存在：{target}", file=sys.stderr)
        return 2

    index = scan_path(target)

    if args.command == "scan":
        try:
            ruleset = (
                load_ruleset(args.rules, base=default_ruleset()) if args.rules else None
            )
        except (ValueError, OSError) as exc:
            print(f"错误：规则加载失败：{exc}", file=sys.stderr)
            return 2
        findings = analyze_project(index, build_cfgs(index), ruleset=ruleset)
        if args.format == "sarif":
            print(render_sarif(findings))
        else:
            print(render_scan(index, findings, args.format))
        for path, message in index.errors:
            print(f"警告：解析失败 {path}: {message}", file=sys.stderr)
        has_high = any(finding.severity == "high" for finding in findings)
        if has_high and not args.exit_zero:
            return 1
        return 0

    cfgs = _select_functions(build_cfgs(index), args.function)
    if not cfgs:
        print(f"错误：找不到函数 {args.function}", file=sys.stderr)
        return 2

    if args.dot:
        dot = render_cfg_dot(cfgs)
        if args.out:
            try:
                Path(args.out).write_text(dot, encoding="utf-8")
            except OSError as exc:
                print(f"错误：无法写入 {args.out}: {exc}", file=sys.stderr)
                return 2
            print(f"已写入 {args.out}")
        else:
            print(dot, end="")
        return 0

    print(render_cfgs(cfgs, args.format))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
