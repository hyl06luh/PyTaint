"""命令行入口：``pytaint scan`` / ``cfg`` / ``rules``。"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from pytaint import __version__
from pytaint.analysis.intra import analyze_project
from pytaint.config import ScanConfig, discover_config, load_config
from pytaint.frontend.cfg import build_cfgs
from pytaint.frontend.parser import scan_path
from pytaint.models.rules import default_ruleset, load_ruleset
from pytaint.report.html import render_html
from pytaint.report.render import render_cfg_dot, render_cfgs, render_rules, render_scan
from pytaint.report.sarif import render_sarif
from pytaint.report.suppress import (
    IgnoreRule,
    filter_findings,
    load_baseline,
    write_baseline,
)

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "none": 0}


def _add_config_args(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument(
        "--config",
        metavar="FILE",
        help="指定 pytaint.toml 配置文件（默认在目标目录/当前目录自动发现）",
    )
    subparser.add_argument(
        "--no-config",
        action="store_true",
        help="忽略配置文件，只用 CLI 参数与默认值",
    )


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
        choices=("text", "json", "sarif", "html"),
        default="text",
        help="输出格式（默认 text；sarif 用于 Code Scanning；html 为单文件报告）",
    )
    scan.add_argument(
        "--exit-zero",
        action="store_true",
        help="无论发现什么级别都返回 0（等价于 --fail-on none，CI 宽容模式）",
    )
    scan.add_argument(
        "--fail-on",
        choices=("high", "medium", "low", "none"),
        default=argparse.SUPPRESS,
        help="达到该严重级即返回退出码 1（默认 high，可被配置文件覆盖）",
    )
    scan.add_argument(
        "--min-severity",
        choices=("low", "medium", "high"),
        default=argparse.SUPPRESS,
        help="只报告达到该严重级及以上的发现（默认 low）",
    )
    scan.add_argument(
        "--rules",
        action="append",
        metavar="FILE",
        default=argparse.SUPPRESS,
        help="追加/覆盖 YAML 规则文件（可重复；默认使用随包规则）",
    )
    scan.add_argument(
        "--baseline",
        metavar="FILE",
        default=argparse.SUPPRESS,
        help="应用基线文件：命中基线的发现不计入报告与退出码",
    )
    scan.add_argument(
        "--write-baseline",
        metavar="FILE",
        help="把当前（已应用内联忽略的）发现写成基线文件",
    )
    scan.add_argument(
        "--exclude",
        action="append",
        metavar="PATTERN",
        default=argparse.SUPPRESS,
        help="排除匹配的目录/文件（glob，可重复；如 tests/* 或 venv）",
    )
    scan.add_argument(
        "--ignore",
        action="append",
        metavar="RULE:PATTERN",
        default=argparse.SUPPRESS,
        help="规则级忽略（可重复）：漏洞类型或 * + 路径 glob，如 SQLI:legacy/*",
    )
    _add_config_args(scan)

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
    cfg.add_argument(
        "--exclude",
        action="append",
        metavar="PATTERN",
        default=argparse.SUPPRESS,
        help="排除匹配的目录/文件（glob，可重复）",
    )
    _add_config_args(cfg)

    rules = subparsers.add_parser("rules", help="查看当前加载的 source/sink/sanitizer 规则")
    rules.add_argument(
        "--rules",
        action="append",
        metavar="FILE",
        help="追加/覆盖 YAML 规则文件（可重复；默认使用随包规则）",
    )
    rules.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="输出格式",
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


def _load_ruleset_checked(files):
    """加载规则；失败打印错误并返回 None。"""
    try:
        if files:
            return load_ruleset(files, base=default_ruleset())
        return default_ruleset()
    except (ValueError, OSError) as exc:
        print(f"错误：规则加载失败：{exc}", file=sys.stderr)
        return None


def _effective_config(args, target: Path):
    """返回 (ScanConfig, 错误信息或 None)。"""
    explicit = getattr(args, "config", None)
    if getattr(args, "no_config", False):
        if explicit:
            return None, "--config 与 --no-config 不能同时使用"
        return ScanConfig(), None
    path = Path(explicit) if explicit else discover_config(target)
    if path is None:
        return ScanConfig(), None
    try:
        return load_config(path), None
    except (OSError, ValueError) as exc:
        return None, f"配置加载失败：{exc}"


def _parse_ignore_specs(specs) -> list[IgnoreRule]:
    rules = []
    for spec in specs:
        if ":" not in spec:
            raise ValueError(f"--ignore 需要 RULE:PATTERN 形式，收到 {spec!r}")
        rule, pattern = spec.split(":", 1)
        if not rule.strip() or not pattern.strip():
            raise ValueError(f"--ignore 格式错误：{spec!r}")
        rules.append(IgnoreRule(rule=rule.strip().upper(), path=pattern.strip()))
    return rules


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "rules":
        ruleset = _load_ruleset_checked(args.rules)
        if ruleset is None:
            return 2
        print(render_rules(ruleset, args.format))
        return 0

    target = Path(args.path)
    if not target.exists():
        print(f"错误：路径不存在：{target}", file=sys.stderr)
        return 2

    config, config_error = _effective_config(args, target)
    if config_error:
        print(f"错误：{config_error}", file=sys.stderr)
        return 2

    if args.command == "scan":
        exclude = getattr(args, "exclude", None) or config.exclude
        index = scan_path(target, exclude=exclude)

        rule_files = getattr(args, "rules", None) or config.rules or None
        ruleset = _load_ruleset_checked(rule_files)
        if rule_files and ruleset is None:
            return 2
        findings = analyze_project(index, build_cfgs(index), ruleset=ruleset)

        base_dir = index.root if index.root.is_dir() else index.root.parent
        baseline_file = getattr(args, "baseline", None) or config.baseline
        baseline_keys = None
        bootstrap = (
            bool(baseline_file)
            and bool(args.write_baseline)
            and Path(baseline_file).resolve() == Path(args.write_baseline).resolve()
            and not Path(baseline_file).exists()
        )
        if baseline_file and not bootstrap:
            try:
                baseline_keys = load_baseline(baseline_file)
            except (OSError, ValueError) as exc:
                print(f"错误：基线加载失败：{exc}", file=sys.stderr)
                return 2
        ignore_specs = getattr(args, "ignore", None)
        try:
            ignore_rules = (
                _parse_ignore_specs(ignore_specs) if ignore_specs else config.ignore
            )
        except ValueError as exc:
            print(f"错误：{exc}", file=sys.stderr)
            return 2
        findings, suppression = filter_findings(
            findings, base_dir, baseline_keys, ignore_rules
        )

        min_severity = getattr(args, "min_severity", None) or config.min_severity
        min_rank = _SEVERITY_RANK[min_severity]
        findings = [
            finding
            for finding in findings
            if _SEVERITY_RANK.get(finding.severity, 0) >= min_rank
        ]

        if args.write_baseline:
            try:
                write_baseline(args.write_baseline, findings)
            except OSError as exc:
                print(f"错误：无法写入基线 {args.write_baseline}: {exc}", file=sys.stderr)
                return 2
            print(
                f"已写入基线 {args.write_baseline}（{len(findings)} 条）",
                file=sys.stderr,
            )

        if args.format == "sarif":
            print(render_sarif(findings))
        elif args.format == "html":
            print(render_html(index, findings, suppression.total))
        else:
            print(render_scan(index, findings, args.format, suppressed=suppression.total))

        for path, message in index.errors:
            print(f"警告：解析失败 {path}: {message}", file=sys.stderr)

        fail_on = getattr(args, "fail_on", None) or config.fail_on
        threshold = "none" if args.exit_zero else fail_on
        limit = _SEVERITY_RANK[threshold]
        if limit and any(
            _SEVERITY_RANK.get(finding.severity, 0) >= limit for finding in findings
        ):
            return 1
        return 0

    exclude = getattr(args, "exclude", None) or config.exclude
    index = scan_path(target, exclude=exclude)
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
