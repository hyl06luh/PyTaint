"""扫描结果的渲染。"""

from __future__ import annotations

import json

from pytaint import __version__
from pytaint.frontend.parser import ProjectIndex

STAGE = "M0"


def _payload(index: ProjectIndex) -> dict:
    return {
        "tool": {"name": "pytaint", "version": __version__, "stage": STAGE},
        "target": str(index.root),
        "stats": {
            "files": index.file_count,
            "parse_errors": len(index.errors),
            "functions": index.function_count,
            "classes": index.class_count,
            "routes": index.route_count,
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
        "findings": [],
        "analysis": {
            "enabled": False,
            "reason": "M0 骨架：污点分析自 M2 起接入，本次仅建立索引",
        },
        "errors": [{"file": str(path), "error": msg} for path, msg in index.errors],
    }


def render_scan(index: ProjectIndex, fmt: str = "text") -> str:
    if fmt == "json":
        return json.dumps(_payload(index), ensure_ascii=False, indent=2)

    lines = [
        f"PyTaint {__version__} — {STAGE} 骨架",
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
    lines.append("分析能力: 尚未接入（M1–M4），本次仅建立索引，findings 为空。")
    return "\n".join(lines)
