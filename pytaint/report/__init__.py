"""报告层：把扫描结果与 CFG 渲染为 text / json / dot / sarif。"""

from pytaint.report.render import render_cfg_dot, render_cfgs, render_scan
from pytaint.report.sarif import build_sarif, render_sarif

__all__ = ["build_sarif", "render_cfg_dot", "render_cfgs", "render_sarif", "render_scan"]
