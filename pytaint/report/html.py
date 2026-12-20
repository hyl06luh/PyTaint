"""单文件 HTML 报告（M7）：带严重级、flow、代码片段，全部内容做 HTML 转义。"""

from __future__ import annotations

import html
from pathlib import Path

from pytaint import __version__

__all__ = ["render_html"]

_SEVERITY_COLORS = {"high": "#d32f2f", "medium": "#ed6c02", "low": "#2e7d32"}

_STYLE = """
body { font-family: -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif;
       margin: 2rem auto; max-width: 1100px; color: #1f2328; padding: 0 1rem; }
h1 { font-size: 1.4rem; }
.meta { color: #57606a; font-size: 0.9rem; margin-bottom: 1.5rem; }
table { width: 100%; border-collapse: collapse; font-size: 0.92rem; }
th, td { border: 1px solid #d0d7de; padding: 0.5rem 0.6rem; text-align: left;
         vertical-align: top; }
th { background: #f6f8fa; }
.badge { display: inline-block; padding: 0.1rem 0.45rem; border-radius: 0.4rem;
         color: #fff; font-size: 0.78rem; font-weight: 600; }
.flow { font-family: Consolas, Menlo, monospace; font-size: 0.82rem;
        word-break: break-all; }
pre { background: #f6f8fa; border: 1px solid #d0d7de; border-radius: 0.4rem;
      padding: 0.5rem; margin: 0.4rem 0 0; overflow-x: auto; font-size: 0.82rem; }
.line-hit { background: #ffebe9; font-weight: 600; }
"""


def _snippet(base_dir: Path, file: str, line: int) -> str:
    try:
        raw = (Path(base_dir) / file).read_bytes()
        for encoding in ("utf-8-sig", "gbk"):
            try:
                text = raw.decode(encoding)
                break
            except UnicodeDecodeError:
                continue
        else:
            return ""
        lines = text.splitlines()
        start = max(1, line - 1)
        end = min(len(lines), line + 1)
        parts = []
        for number in range(start, end + 1):
            marker = "&gt;" if number == line else " "
            css = ' class="line-hit"' if number == line else ""
            parts.append(
                f"<pre{css}>{marker} {number:>4}  {html.escape(lines[number - 1])}</pre>"
            )
        return "".join(parts)
    except OSError:
        return ""


def render_html(index, findings, suppressed: int = 0) -> str:
    base_dir = index.root if index.root.is_dir() else index.root.parent

    rows = []
    for finding in findings:
        color = _SEVERITY_COLORS.get(finding.severity, "#57606a")
        snippet = _snippet(base_dir, finding.file, finding.line)
        rows.append(
            "<tr>"
            f'<td><span class="badge" style="background:{color}">'
            f"{html.escape(finding.severity.upper())}</span></td>"
            f"<td>{html.escape(finding.vuln_type)}<br>"
            f"<small>{html.escape(finding.cwe)}</small></td>"
            f"<td>{html.escape(finding.file)}:{finding.line}<br>"
            f"<code>{html.escape(finding.sink)}</code></td>"
            f'<td><div class="flow">{html.escape(finding.flow)}</div>{snippet}</td>'
            "</tr>"
        )

    suppressed_line = (
        f"<p class=\"meta\">已抑制 {suppressed} 条（内联注释 / 基线 / 忽略规则）。</p>"
        if suppressed
        else ""
    )
    body = "\n".join(rows) if rows else "<tr><td colspan=\"4\">未发现污点路径。</td></tr>"
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>PyTaint 报告 - {html.escape(str(index.root))}</title>
<style>{_STYLE}</style>
</head>
<body>
<h1>PyTaint {html.escape(__version__)} — Python Web 污点分析器</h1>
<p class="meta">目标：{html.escape(str(index.root))} ｜ 文件 {index.file_count} ｜
函数 {index.function_count} ｜ 路由 {index.route_count} ｜ 发现 {len(findings)}</p>
{suppressed_line}
<table>
<thead><tr><th>级别</th><th>类型</th><th>位置 / sink</th><th>flow 与代码片段</th></tr></thead>
<tbody>
{body}
</tbody>
</table>
</body>
</html>
"""
