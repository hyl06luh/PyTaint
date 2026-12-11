"""报告层：把扫描结果与 CFG 渲染为 text / json / dot（M4 增加 sarif）。"""

from pytaint.report.render import render_cfg_dot, render_cfgs, render_scan

__all__ = ["render_cfg_dot", "render_cfgs", "render_scan"]
