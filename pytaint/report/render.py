"""扫描结果与 CFG 的渲染。"""

from __future__ import annotations

import json
import re
from dataclasses import asdict

from pytaint import __version__
from pytaint.frontend.parser import ProjectIndex

def _payload(index: ProjectIndex, findings, suppressed: int = 0) -> dict:
    return {
        "tool": {"name": "pytaint", "version": __version__, "stage": "release"},
        "target": str(index.root),
        "stats": {
            "files": index.file_count,
            "parse_errors": len(index.errors),
            "functions": index.function_count,
            "classes": index.class_count,
            "routes": index.route_count,
            "findings": len(findings),
            "suppressed": suppressed,
        },
        "routes": [
            {
                "path": route.path,
                "view": route.view,
                "line": route.lineno,
                "file": route.file,
                "framework": route.framework,
            }
            for route in index.iter_routes()
        ],
        "findings": [asdict(finding) for finding in findings],
        "analysis": {
            "enabled": True,
            "scope": "intraprocedural (M2)；过程间摘要自 M3 接入",
        },
        "errors": [{"file": str(path), "error": msg} for path, msg in index.errors],
    }


def render_scan(index: ProjectIndex, findings, fmt: str = "text", suppressed: int = 0) -> str:
    if fmt == "json":
        return json.dumps(
            _payload(index, findings, suppressed), ensure_ascii=False, indent=2
        )

    lines = [
        f"PyTaint {__version__} — Python Web 污点分析器",
        f"扫描路径: {index.root}",
        f"Python 文件: {index.file_count}（解析失败 {len(index.errors)}）",
        f"函数: {index.function_count}",
        f"类: {index.class_count}",
        f"识别到的路由: {index.route_count}",
    ]
    routes = list(index.iter_routes())
    if routes:
        lines.append("路由列表:")
        for route in routes:
            lines.append(f"  - {route.path} -> {route.view}（{route.file}:{route.lineno}）")
    if suppressed:
        lines.append(f"已抑制 {suppressed} 条（内联注释/基线/忽略规则）")
    lines.append(f"发现 {len(findings)} 条疑似污点路径:")
    for finding in findings:
        lines.append(
            f"  [{finding.severity.upper()}] {finding.vuln_type}({finding.cwe}) "
            f"{finding.file}:{finding.line} sink={finding.sink}"
        )
        lines.append(f"      flow: {finding.flow}")
    return "\n".join(lines)


def render_rules(ruleset, fmt: str = "text") -> str:
    """``pytaint rules``：列出当前加载的 source/sink/sanitizer。"""
    if fmt == "json":
        payload = {
            "tool": {"name": "pytaint", "version": __version__, "stage": "release"},
            "sources": list(ruleset.sources),
            "source_calls": list(ruleset.source_calls),
            "sinks": [
                {
                    "name": name,
                    "vuln_type": spec.vuln_type,
                    "severity": spec.severity,
                    "cwe": spec.cwe,
                    "positions": list(spec.positions) if spec.positions is not None else None,
                }
                for name, spec in ruleset.sinks.items()
            ],
            "sanitizers": list(ruleset.sanitizers),
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)

    lines = [
        f"PyTaint {__version__} — 规则集",
        f"来源: {', '.join(ruleset.origins) or '(none)'}",
        f"sources ({len(ruleset.sources)}):",
    ]
    lines += [f"  - {name}" for name in ruleset.sources]
    lines.append(f"source calls ({len(ruleset.source_calls)}):")
    lines += [f"  - {name}" for name in ruleset.source_calls]
    lines.append(f"sinks ({len(ruleset.sinks)}):")
    for name, spec in ruleset.sinks.items():
        positions = "全部参数" if spec.positions is None else f"位置参数 {list(spec.positions)}"
        lines.append(
            f"  - {name}  [{spec.vuln_type} | {spec.severity} | {spec.cwe} | {positions}]"
        )
    lines.append(f"sanitizers ({len(ruleset.sanitizers)}):")
    lines += [f"  - {name}" for name in ruleset.sanitizers]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CFG 输出（M1）
# ---------------------------------------------------------------------------

_DOT_EDGE_ATTRS = {
    "fall": "",
    "true": ' [color=green, label="T"]',
    "false": ' [color=red, label="F"]',
    "back": ' [color=blue, constraint=false]',
    "continue": ' [color=purple, style=dashed]',
    "break": ' [color=orange, style=dashed]',
    "except": ' [color=gray, style=dashed, label="X"]',
    "return": " [style=bold]",
    "raise": ' [color=crimson, style=dashed, label="raise"]',
}


def _block_desc(block) -> str:
    if block.label:
        return block.label
    if not block.stmts:
        return "(empty)"
    lines = block.lines
    kinds = "+".join(type(stmt).__name__ for stmt in block.stmts[:2])
    more = "" if len(block.stmts) <= 2 else f"+{len(block.stmts) - 2}"
    if lines is None:
        return kinds + more
    start, end = lines
    span = f"L{start}" if start == end else f"L{start}-{end}"
    return f"{kinds}{more} @{span}"


def _esc(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def render_cfgs(cfgs, fmt: str = "text") -> str:
    if fmt == "json":
        payload = {
            "tool": {"name": "pytaint", "version": __version__, "stage": "M1"},
            "functions": [_cfg_payload(cfg) for cfg in cfgs],
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)

    lines = [f"PyTaint {__version__} — M1 CFG"]
    for cfg in cfgs:
        func = cfg.function
        lines.append(
            f"{func.file}::{func.qualname}: "
            f"blocks={len(cfg.blocks)} edges={len(cfg.edges)} "
            f"unreachable={len(cfg.unreachable)}"
        )
        for block in cfg.blocks:
            flag = " [不可达]" if block.id in cfg.unreachable else ""
            lines.append(f"  b{block.id}: {_block_desc(block)}{flag}")
        for edge in cfg.edges:
            lines.append(f"    b{edge.src} -{edge.kind}-> b{edge.dst}")
    return "\n".join(lines)


def _cfg_payload(cfg) -> dict:
    func = cfg.function
    return {
        "name": func.name,
        "qualname": func.qualname,
        "file": func.file,
        "lineno": func.lineno,
        "entry": cfg.entry,
        "exit": cfg.exit,
        "unreachable": sorted(cfg.unreachable),
        "blocks": [
            {
                "id": block.id,
                "label": block.label,
                "lines": list(block.lines) if block.lines else None,
                "stmt_kinds": [type(stmt).__name__ for stmt in block.stmts],
            }
            for block in cfg.blocks
        ],
        "edges": [{"src": e.src, "dst": e.dst, "kind": e.kind} for e in cfg.edges],
    }


def render_cfg_dot(cfgs) -> str:
    """输出单个 DOT 图，函数以 cluster 划分，便于一次渲染整个项目。"""
    lines = [
        "digraph pytaint_cfg {",
        "  // 边语义: fall=顺序 true/false=分支 back=回边",
        "  // continue/break=循环跳转 except=异常 return/raise=离开函数",
        "  rankdir=TB;",
    ]
    for index, cfg in enumerate(cfgs):
        func = cfg.function
        safe_qual = _esc(func.qualname)
        prefix = f"f{index}_{re.sub(r'[^0-9A-Za-z_]', '_', func.qualname)}"
        lines.append(f"  subgraph cluster_{index} {{")
        lines.append(f'    label="{_esc(func.file)}::{safe_qual}";')
        lines.append("    labeljust=l;")
        for block in cfg.blocks:
            flag = ", style=dashed" if block.id in cfg.unreachable else ""
            lines.append(
                f'    {prefix}_b{block.id} [label="{_esc(_block_desc(block))}"{flag}];'
            )
        for edge in cfg.edges:
            attrs = _DOT_EDGE_ATTRS.get(edge.kind, "")
            lines.append(
                f"    {prefix}_b{edge.src} -> {prefix}_b{edge.dst}{attrs};"
            )
        lines.append("  }")
    lines.append("}")
    return "\n".join(lines) + "\n"
