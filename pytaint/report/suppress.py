"""抑制与基线（M7）。

两种抑制方式（在报告与退出码统计之前生效）：

- 内联注释：``# pytaint: ignore``（整行）、``# pytaint: ignore[SQLI,CMDI]``
  （按漏洞类型）、``# pytaint: ignore -- 理由``；写在 sink 行或上一行均可；
- 基线文件：JSON 记录已接受的发现（键 = 文件/行/类型/sink/source_kind），
  用 ``--write-baseline`` 生成、``--baseline`` 应用。

基线匹配（M14）：精确键（含行号）匹配，或行号变化时退回忽略行号的模糊键
（文件/类型/sink/source_kind）匹配。
"""

from __future__ import annotations

import json
import fnmatch
import re
from dataclasses import dataclass
from pathlib import Path

__all__ = [
    "BASELINE_VERSION",
    "IgnoreRule",
    "SuppressionStats",
    "parse_inline_ignores",
    "baseline_key",
    "baseline_fuzzy_key",
    "load_baseline",
    "write_baseline",
    "filter_findings",
]

BASELINE_VERSION = 1
DEFAULT_BASELINE_FILENAME = "pytaint-baseline.json"

_IGNORE_RE = re.compile(
    r"#\s*pytaint:\s*ignore(?:\[(?P<codes>[^\]]*)\])?(?:\s*--\s*(?P<reason>.*))?"
)


@dataclass(frozen=True)
class SuppressionStats:
    inline: int = 0
    baseline: int = 0
    ignored: int = 0

    @property
    def total(self) -> int:
        return self.inline + self.baseline + self.ignored


@dataclass(frozen=True)
class IgnoreRule:
    """规则级忽略：漏洞类型（``*`` 表示全部）+ 相对扫描根目录的路径 glob。"""

    rule: str
    path: str
    reason: str = ""


def _match_glob(rel_path: str, pattern: str) -> bool:
    pat = pattern.strip().strip("/")
    if not pat:
        return False
    if fnmatch.fnmatch(rel_path, pat):
        return True
    if "/" not in pat and pat in rel_path.split("/"):
        return True
    return False


def parse_inline_ignores(text: str) -> dict[int, frozenset[str] | None]:
    """扫描源码，返回 行号 -> 被忽略的漏洞类型集合（``None`` 表示全部）。"""
    ignores: dict[int, frozenset[str] | None] = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        match = _IGNORE_RE.search(line)
        if match is None:
            continue
        codes = match.group("codes")
        if codes is None:
            ignores[lineno] = None
        else:
            values = frozenset(
                code.strip().upper() for code in codes.split(",") if code.strip()
            )
            ignores[lineno] = values if values else None
    return ignores


def _read_source(path: Path) -> str:
    raw = path.read_bytes()
    for encoding in ("utf-8-sig", "gbk"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return ""


def baseline_key(finding) -> str:
    return "|".join(
        [
            str(finding.file),
            str(finding.line),
            str(finding.vuln_type),
            str(finding.sink),
            str(finding.source_kind),
        ]
    )


def baseline_fuzzy_key(finding) -> str:
    """忽略行号的模糊基线键：文件|类型|sink|source_kind（M14）。"""
    return "|".join(
        [
            str(finding.file),
            str(finding.vuln_type),
            str(finding.sink),
            str(finding.source_kind),
        ]
    )


def _entry_key(entry: dict) -> str:
    return "|".join(
        [
            str(entry.get("file", "")),
            str(entry.get("line", "")),
            str(entry.get("vuln_type", "")),
            str(entry.get("sink", "")),
            str(entry.get("source_kind", "")),
        ]
    )


def _entry_fuzzy_key(entry: dict) -> str:
    return "|".join(
        [
            str(entry.get("file", "")),
            str(entry.get("vuln_type", "")),
            str(entry.get("sink", "")),
            str(entry.get("source_kind", "")),
        ]
    )


def load_baseline(path: str | Path) -> set[str]:
    """读取基线文件，返回可匹配的键集合。格式错误抛 ``ValueError``。"""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"基线文件不是合法 JSON：{exc}") from exc
    if not isinstance(data, dict) or data.get("version") != BASELINE_VERSION:
        raise ValueError(f"仅支持 version: {BASELINE_VERSION} 的基线文件")
    findings = data.get("findings")
    if not isinstance(findings, list):
        raise ValueError("基线文件缺少 findings 列表")
    keys: set[str] = set()
    for entry in findings:
        if not isinstance(entry, dict):
            continue
        keys.add(_entry_key(entry))
        keys.add(_entry_fuzzy_key(entry))
    return keys


def write_baseline(path: str | Path, findings) -> None:
    payload = {
        "version": BASELINE_VERSION,
        "tool": "pytaint",
        "findings": [
            {
                "file": finding.file,
                "line": finding.line,
                "vuln_type": finding.vuln_type,
                "sink": finding.sink,
                "source_kind": finding.source_kind,
                "severity": finding.severity,
                "cwe": finding.cwe,
            }
            for finding in findings
        ],
    }
    Path(path).write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def filter_findings(
    findings,
    base_dir: Path,
    baseline_keys: set[str] | None = None,
    ignore_rules: list[IgnoreRule] | None = None,
) -> tuple[list, SuppressionStats]:
    """应用内联忽略与基线；返回 (保留的发现, 统计)。"""
    keeps: list = []
    inline_suppressed = 0
    baseline_suppressed = 0
    ignored_suppressed = 0
    rules = list(ignore_rules or [])
    cache: dict[str, dict[int, frozenset[str] | None]] = {}

    for finding in findings:
        ignores = cache.get(finding.file)
        if ignores is None:
            try:
                ignores = parse_inline_ignores(
                    _read_source(Path(base_dir) / finding.file)
                )
            except OSError:
                ignores = {}
            cache[finding.file] = ignores

        suppressed = False
        for lineno in (finding.line, finding.line - 1):
            if lineno not in ignores:
                continue
            rule = ignores[lineno]
            if rule is None or finding.vuln_type.upper() in rule:
                suppressed = True
                break
        if suppressed:
            inline_suppressed += 1
            continue

        if baseline_keys and (
            baseline_key(finding) in baseline_keys
            or baseline_fuzzy_key(finding) in baseline_keys
        ):
            baseline_suppressed += 1
            continue

        ignored = False
        for rule in rules:
            if rule.rule != "*" and finding.vuln_type.upper() != rule.rule.upper():
                continue
            if _match_glob(finding.file, rule.path):
                ignored = True
                break
        if ignored:
            ignored_suppressed += 1
            continue
        keeps.append(finding)

    return keeps, SuppressionStats(
        inline=inline_suppressed,
        baseline=baseline_suppressed,
        ignored=ignored_suppressed,
    )
