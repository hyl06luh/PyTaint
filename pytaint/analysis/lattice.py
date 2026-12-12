"""污点抽象格（M2）。

抽象域：变量到 ``TaintLabel`` 集合的映射；格的序关系是集合包含，
`⊔` 是集合并。``EMPTY_TAINT`` 是最小元（未污染）。
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["TaintLabel", "TaintSet", "EMPTY_TAINT", "join", "leq"]

TaintSet = frozenset["TaintLabel"]
EMPTY_TAINT: TaintSet = frozenset()


@dataclass(frozen=True)
class TaintLabel:
    """一个污点源实例：`site` 是 source 出现位置，`kind` 是 source 类别。"""

    site: str
    kind: str


def join(a: TaintSet, b: TaintSet) -> TaintSet:
    """格上的 `⊔`：集合并（may 分析）。"""
    return a | b


def leq(a: TaintSet, b: TaintSet) -> bool:
    """格上的偏序 `⊑`：子集关系。"""
    return a <= b
