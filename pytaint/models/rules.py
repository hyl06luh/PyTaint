"""规则加载（M4）：source / sink / sanitizer 由 YAML 声明。

默认规则随包分发（``pytaint/data/rules/*.yaml``），用户可用
``--rules`` 追加或覆盖；同名 sink 以用户文件为准。

匹配语义：
- 含 ``.`` 的模式按限定名匹配（等于或以 ``.模式`` 结尾），如 ``os.system``；
- 不含 ``.`` 的模式按调用名末段匹配（``execute`` / ``open`` 等）。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Iterable

import yaml

__all__ = ["SinkSpec", "RuleSet", "load_ruleset", "default_ruleset"]

_SEVERITIES = frozenset({"high", "medium", "low"})


@dataclass(frozen=True)
class SinkSpec:
    pattern: str
    vuln_type: str
    severity: str
    cwe: str
    positions: tuple[int, ...] | None = None


@dataclass
class RuleSet:
    sources: tuple[str, ...] = ()
    source_calls: tuple[str, ...] = ()
    sinks: dict[str, SinkSpec] = field(default_factory=dict)
    sanitizers: tuple[str, ...] = ()
    origins: tuple[str, ...] = ()

    def is_source_attr(self, dotted: str) -> bool:
        return any(_matches(dotted, pattern) for pattern in self.sources)

    def is_source_call(self, dotted: str) -> bool:
        """source 调用：显式 ``match: call`` 的 source，或 source 容器上的方法调用。"""
        if any(_matches(dotted, pattern) for pattern in self.source_calls):
            return True
        if "." not in dotted:
            return False
        return self.is_source_attr(dotted.rsplit(".", 1)[0])

    def is_sanitizer_call(self, dotted: str) -> bool:
        return any(_matches(dotted, pattern) for pattern in self.sanitizers)

    def sink_info(
        self, dotted: str
    ) -> tuple[str, str, str, str, tuple[int, ...] | None] | None:
        """返回 (命中模式, 漏洞类型, 严重级, CWE, 敏感参数位置)。"""
        for pattern, spec in self.sinks.items():
            if _sink_matches(dotted, pattern):
                return pattern, spec.vuln_type, spec.severity, spec.cwe, spec.positions
        return None


def _matches(dotted: str, pattern: str) -> bool:
    return dotted == pattern or dotted.endswith("." + pattern)


def _sink_matches(dotted: str, pattern: str) -> bool:
    if "." in pattern:
        return _matches(dotted, pattern)
    return dotted.rsplit(".", 1)[-1] == pattern


def _parse_positions(raw) -> tuple[int, ...] | None:
    if raw is None:
        return None
    if not isinstance(raw, list) or not all(isinstance(i, int) and i >= 0 for i in raw):
        raise ValueError("sink.positions 必须是下标列表，如 [0]")
    return tuple(raw)


def load_ruleset(paths: Iterable[str | Path], base: RuleSet | None = None) -> RuleSet:
    """从 YAML 文件加载规则集（后加载的同名 sink 覆盖先前的）。

    ``base`` 存在时在其基础上扩展：用户文件通常只写增量规则，
    不应意外清空默认 source/sink。
    """
    sources: list[str] = list(base.sources) if base else []
    source_calls: list[str] = list(base.source_calls) if base else []
    sanitizers: list[str] = list(base.sanitizers) if base else []
    sinks: dict[str, SinkSpec] = dict(base.sinks) if base else {}
    origins: list[str] = list(base.origins) if base else []

    for raw_path in paths:
        path = Path(raw_path)
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except OSError as exc:
            raise ValueError(f"无法读取规则文件 {path}: {exc}") from exc
        if data.get("version") != 1:
            raise ValueError(f"{path}: 仅支持 version: 1")

        for item in data.get("sources", []) or []:
            match = item.get("match", "attr")
            if match not in {"attr", "call"}:
                raise ValueError(
                    f"{path}: 不支持的 source match 类型 {match}（允许 ['attr', 'call']）"
                )
            name = _require_name(item, path)
            bucket = sources if match == "attr" else source_calls
            if name not in bucket:
                bucket.append(name)

        for item in data.get("sinks", []) or []:
            _require_match(item, path, {"call"})
            name = _require_name(item, path)
            severity = item.get("severity")
            if severity not in _SEVERITIES:
                raise ValueError(f"{path}: sink {name} 的 severity 必须是 {sorted(_SEVERITIES)}")
            cwe = item.get("cwe")
            if not isinstance(cwe, str) or not cwe.strip():
                raise ValueError(f"{path}: sink {name} 缺少 cwe")
            sinks[name] = SinkSpec(
                pattern=name,
                vuln_type=str(item.get("type") or _default_type(name)),
                severity=severity,
                cwe=cwe.strip(),
                positions=_parse_positions(item.get("positions")),
            )

        for item in data.get("sanitizers", []) or []:
            _require_match(item, path, {"call"})
            name = _require_name(item, path)
            if name not in sanitizers:
                sanitizers.append(name)

        origins.append(str(path))

    return RuleSet(
        sources=tuple(sources),
        source_calls=tuple(source_calls),
        sinks=sinks,
        sanitizers=tuple(sanitizers),
        origins=tuple(origins),
    )


def _require_match(item: dict, path: Path, allowed: set[str]) -> None:
    if item.get("match", "call") not in allowed:
        raise ValueError(f"{path}: 不支持的 match 类型 {item.get('match')}（允许 {sorted(allowed)}）")


def _require_name(item: dict, path: Path) -> str:
    name = item.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError(f"{path}: 规则缺少 name")
    return name.strip()


def _default_type(name: str) -> str:
    lowered = name.lower()
    if "execute" in lowered:
        return "SQLI"
    if name in {"os.system", "os.popen"} or lowered.startswith("subprocess."):
        return "CMDI"
    if lowered in {"eval", "exec"}:
        return "CODE"
    if lowered.endswith("open"):
        return "PATH"
    if "template" in lowered:
        return "XSS"
    if lowered in {"mark_safe", "render"}:
        return "XSS"
    return "TAINT"


@lru_cache(maxsize=1)
def default_ruleset() -> RuleSet:
    """加载随包分发的默认规则（Flask + Django）。"""
    data_dir = resources.files("pytaint") / "data" / "rules"
    paths = []
    with resources.as_file(data_dir) as directory:
        paths = [directory / "flask.yaml", directory / "django.yaml"]
        return load_ruleset(paths)
