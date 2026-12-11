"""命令行入口：``pytaint scan <path>``。"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from pytaint import __version__
from pytaint.frontend.parser import scan_path
from pytaint.report.render import render_scan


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
        choices=("text", "json"),
        default="text",
        help="输出格式（默认 text；M4 起支持 sarif）",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command != "scan":
        return 2

    target = Path(args.path)
    if not target.exists():
        print(f"错误：路径不存在：{target}", file=sys.stderr)
        return 2

    index = scan_path(target)
    print(render_scan(index, args.format))
    for path, message in index.errors:
        print(f"警告：解析失败 {path}: {message}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
