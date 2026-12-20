"""过程间函数摘要（M3）。

摘要内容（上下文不敏感）：

- ``return_params``：哪些位置参数的污点能到达返回值；
- ``return_concrete``：函数内部产生的具体 source 污点能到达返回值；
- ``param_sinks``：哪些位置参数的污点能到达函数内部的 sink，以及 sink 位置；
- ``return_receiver`` / ``receiver_sinks``（M9）：方法接收者（``self``）的
  污点能否到达返回值 / 方法内部 sink。

参数用符号标签 ``param#i`` 表示；具体标签（真实 source）直接携带。
摘要通过整项目迭代求不动点：某函数的摘要变化会影响其调用者的摘要。
"""

from __future__ import annotations

from dataclasses import dataclass, field

from pytaint.analysis.lattice import TaintLabel

__all__ = ["SinkSite", "FuncSummary", "EMPTY_SUMMARY", "build_internal_index"]


@dataclass(frozen=True)
class SinkSite:
    """callee 内部的一个 sink 调用位点（由参数污点到达）。"""

    file: str
    line: int
    sink: str
    vuln_type: str
    severity: str
    cwe: str


@dataclass
class FuncSummary:
    return_params: frozenset[int] = frozenset()
    return_concrete: frozenset[TaintLabel] = frozenset()
    param_sinks: dict[int, tuple[SinkSite, ...]] = field(default_factory=dict)
    param_names: tuple[str, ...] = ()
    receiver_sinks: tuple[SinkSite, ...] = ()
    return_receiver: bool = False

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, FuncSummary):
            return NotImplemented
        return (
            self.return_params == other.return_params
            and self.return_concrete == other.return_concrete
            and {k: set(v) for k, v in self.param_sinks.items()}
            == {k: set(v) for k, v in other.param_sinks.items()}
            and self.param_names == other.param_names
            and set(self.receiver_sinks) == set(other.receiver_sinks)
            and self.return_receiver == other.return_receiver
        )

    def is_empty(self) -> bool:
        return (
            not self.return_params
            and not self.return_concrete
            and not self.param_sinks
            and not self.receiver_sinks
            and not self.return_receiver
        )


EMPTY_SUMMARY = FuncSummary()


def build_internal_index(cfgs) -> dict[str, list]:
    """按函数名（末段）建立项目内可调用函数索引。

    无类型信息，方法调用（含 ``self.method()``）按名字末段匹配；
    同名函数合并为多个候选，调用方取其摘要并集。
    """
    index: dict[str, list] = {}
    for cfg in cfgs:
        index.setdefault(cfg.function.name, []).append(cfg)
    return index


def merge_summaries(summaries) -> FuncSummary:
    """同名多个候选函数的摘要并集。"""
    merged = FuncSummary()
    return_params: set[int] = set()
    return_concrete: set[TaintLabel] = set()
    param_sinks: dict[int, set[SinkSite]] = {}
    param_names: tuple[str, ...] = ()
    receiver_sinks: set[SinkSite] = set()
    return_receiver = False
    for summary in summaries:
        return_params |= summary.return_params
        return_concrete |= summary.return_concrete
        return_receiver = return_receiver or summary.return_receiver
        if not param_names and summary.param_names:
            param_names = summary.param_names
        receiver_sinks.update(summary.receiver_sinks)
        for param_index, sites in summary.param_sinks.items():
            param_sinks.setdefault(param_index, set()).update(sites)
    merged.return_params = frozenset(return_params)
    merged.return_concrete = frozenset(return_concrete)
    merged.param_sinks = {k: tuple(sorted(v, key=lambda s: (s.file, s.line, s.sink))) for k, v in param_sinks.items()}
    merged.param_names = param_names
    merged.receiver_sinks = tuple(
        sorted(receiver_sinks, key=lambda s: (s.file, s.line, s.sink))
    )
    merged.return_receiver = return_receiver
    return merged
