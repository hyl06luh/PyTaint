"""基线工具适配（M5）：Bandit / Semgrep，未安装时返回 None。"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

__all__ = ["run_bandit", "run_semgrep"]


def _available(tool: str) -> bool:
    return shutil.which(tool) is not None


def run_bandit(case_dir: Path) -> dict | None:
    """返回 {"detected": bool, "issues": int}；未安装或执行失败返回 None。"""
    if not _available("bandit"):
        return None
    try:
        proc = subprocess.run(
            ["bandit", "-q", "-r", "-f", "json", str(case_dir)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        data = json.loads(proc.stdout or "{}")
        if not data:
            # bandit 对参数错误/无法解析时 stdout 为空，不能当作“无发现”
            return None
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError):
        return None
    issues = data.get("results") or []
    return {"detected": bool(issues), "issues": len(issues)}


def run_semgrep(case_dir: Path) -> dict | None:
    """Semgrep 需要联网拉取规则包；不可用/失败时返回 None。"""
    if not _available("semgrep"):
        return None
    try:
        proc = subprocess.run(
            [
                "semgrep",
                "--json",
                "--quiet",
                "--config",
                "p/security-audit",
                str(case_dir),
            ],
            capture_output=True,
            text=True,
            timeout=180,
        )
        data = json.loads(proc.stdout or "{}")
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError):
        return None
    results = data.get("results") or []
    return {"detected": bool(results), "issues": len(results)}
