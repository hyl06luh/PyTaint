"""函数级控制流图（CFG）构建。

M1 范围与建模口径（详见 docs/design.md 第 4 节）：

- 语句级基本块：块内语句顺序执行，表达式不再拆分；
- 结构化控制流：``if/elif/else``、``while``、``for``（含 else 子句）、
  ``try/except/else/finally``、``with``；
- 终止语句：``return`` / ``raise`` / ``break`` / ``continue``；
- 每个函数带一个虚拟出口块（``exit``），终止语句与函数末尾都汇入它。

已知近似（有意为之，均已记录）：

- ``with`` 视为普通语句块，不单独建模上下文管理器的异常路径；
- ``match``、嵌套函数/类定义视为普通语句块，内部结构不展开；
- ``try`` 的异常边以“块”为粒度：从 try 体区域的每个块连到第一个 handler；
- ``break``/``continue``/``return`` 与 ``finally`` 的交互按顺序路径近似，
  不显式重建“跳过 finally”的精确语义。
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field

from pytaint.frontend.parser import FunctionInfo, ProjectIndex

__all__ = ["Block", "Edge", "FunctionCFG", "EDGE_KINDS", "build_cfg", "build_cfgs"]

EDGE_KINDS = (
    "fall",
    "true",
    "false",
    "back",
    "continue",
    "break",
    "except",
    "return",
    "raise",
)


@dataclass
class Block:
    """基本块：一组顺序执行的语句（或分支/循环头标记）。"""

    id: int
    label: str = ""
    stmts: list[ast.AST] = field(default_factory=list)

    @property
    def lines(self) -> tuple[int, int] | None:
        numbers = [s.lineno for s in self.stmts if getattr(s, "lineno", None)]
        if not numbers:
            return None
        return min(numbers), max(numbers)


@dataclass(frozen=True)
class Edge:
    src: int
    dst: int
    kind: str = "fall"


@dataclass
class FunctionCFG:
    function: FunctionInfo
    blocks: list[Block]
    edges: list[Edge]
    entry: int
    exit: int
    unreachable: set[int]

    def successors(self, block_id: int, kind: str | None = None) -> list[int]:
        return [
            e.dst
            for e in self.edges
            if e.src == block_id and (kind is None or e.kind == kind)
        ]

    def predecessors(self, block_id: int, kind: str | None = None) -> list[int]:
        return [
            e.src
            for e in self.edges
            if e.dst == block_id and (kind is None or e.kind == kind)
        ]

    def edge_kinds(self) -> set[str]:
        return {e.kind for e in self.edges}


@dataclass
class _LoopCtx:
    """循环上下文：continue 的目标与收集到的 break 跳转。"""

    continue_target: int
    breaks: list[tuple[int, str]] = field(default_factory=list)


# 语句级“直通”节点：进入下一个基本块
_SIMPLE_STMTS = (
    ast.Expr,
    ast.Assign,
    ast.AugAssign,
    ast.AnnAssign,
    ast.Assert,
    ast.Import,
    ast.ImportFrom,
    ast.Delete,
    ast.Global,
    ast.Nonlocal,
    ast.Pass,
    ast.With,
    ast.AsyncWith,
    ast.Match,
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.ClassDef,
)
# 语句级“终止”节点：不再向下直通
_TERMINAL_STMTS = (ast.Return, ast.Raise, ast.Break, ast.Continue)


class _CFGBuilder:
    def __init__(self) -> None:
        self.blocks: list[Block] = []
        self.edges: list[Edge] = []
        # 已结束循环收集到的 break 跳转：等待连接到循环之后的第一个块
        self.pending_jumps: list[tuple[int, str]] = []
        self.exit_id: int | None = None
        self.entry = self._new_block("entry")

    # ---- 基础操作 -------------------------------------------------------

    def _new_block(self, label: str = "") -> int:
        block = Block(id=len(self.blocks), label=label)
        self.blocks.append(block)
        return block.id

    def _edge(self, src: int, dst: int, kind: str = "fall") -> None:
        self.edges.append(Edge(src, dst, kind))

    def _link(
        self,
        frontier: list[tuple[int, str]],
        dst: int,
        kind: str | None = None,
    ) -> None:
        for src, src_kind in frontier:
            self._edge(src, dst, kind or src_kind)

    def _new_successor(
        self,
        frontier: list[tuple[int, str]],
        label: str = "",
    ) -> int:
        """新建块并连接：先接 frontier，再接挂起的 break 跳转。"""
        block = self._new_block(label)
        self._link(frontier, block)
        self._flush_pending(block)
        return block

    def _flush_pending(self, dst: int) -> None:
        for src, kind in self.pending_jumps:
            self._edge(src, dst, kind)
        self.pending_jumps.clear()

    # ---- 语句序列 -------------------------------------------------------

    def _build_seq(
        self,
        stmts: list[ast.stmt],
        frontier: list[tuple[int, str]],
        loop: _LoopCtx | None,
    ) -> list[tuple[int, str]]:
        current = list(frontier)
        for stmt in stmts:
            current = self._build_stmt(stmt, current, loop)
        return current

    def _build_stmt(
        self,
        stmt: ast.stmt,
        frontier: list[tuple[int, str]],
        loop: _LoopCtx | None,
    ) -> list[tuple[int, str]]:
        if isinstance(stmt, ast.If):
            return self._build_if(stmt, frontier, loop)
        if isinstance(stmt, (ast.While, ast.For, ast.AsyncFor)):
            return self._build_loop(stmt, frontier, loop)
        if isinstance(stmt, ast.Try):
            return self._build_try(stmt, frontier, loop)
        if isinstance(stmt, _TERMINAL_STMTS):
            return self._build_terminal(stmt, frontier, loop)
        if isinstance(stmt, _SIMPLE_STMTS):
            return self._build_simple(stmt, frontier)
        # 未知语句类型：按普通语句处理，保持前向兼容
        return self._build_simple(stmt, frontier)

    def _build_simple(
        self,
        stmt: ast.stmt,
        frontier: list[tuple[int, str]],
    ) -> list[tuple[int, str]]:
        block = self._new_successor(frontier)
        self.blocks[block].stmts.append(stmt)
        return [(block, "fall")]

    def _build_terminal(
        self,
        stmt: ast.stmt,
        frontier: list[tuple[int, str]],
        loop: _LoopCtx | None,
    ) -> list[tuple[int, str]]:
        block = self._new_block()
        self.blocks[block].stmts.append(stmt)
        self._link(frontier, block)
        # 循环结束后紧跟 return/raise 时，挂起的 break 也应汇入该块
        self._flush_pending(block)
        if isinstance(stmt, ast.Return):
            self._record_exit(block, "return")
        elif isinstance(stmt, ast.Raise):
            self._record_exit(block, "raise")
        elif isinstance(stmt, ast.Break):
            if loop is None:
                # 语法错误（循环外 break）：按普通终止处理，避免崩溃
                self._record_exit(block, "break")
            else:
                loop.breaks.append((block, "break"))
        elif isinstance(stmt, ast.Continue):
            if loop is None:
                self._record_exit(block, "continue")
            else:
                self._edge(block, loop.continue_target, "continue")
        return []

    def _record_exit(self, block: int, kind: str) -> None:
        if self.exit_id is None:
            self.exit_id = self._new_block("exit")
        self._edge(block, self.exit_id, kind)

    def _build_if(
        self,
        stmt: ast.If,
        frontier: list[tuple[int, str]],
        loop: _LoopCtx | None,
    ) -> list[tuple[int, str]]:
        cond = self._new_successor(frontier, label=f"if@{stmt.lineno}")
        cond_block = self.blocks[cond]
        cond_block.stmts.append(stmt)

        then_frontier = self._build_seq(stmt.body, [(cond, "true")], loop)
        if stmt.orelse:
            else_frontier = self._build_seq(stmt.orelse, [(cond, "false")], loop)
        else:
            else_block = self._new_block("else")
            self._edge(cond, else_block, "false")
            else_frontier = [(else_block, "fall")]
        return then_frontier + else_frontier

    def _build_loop(
        self,
        stmt: ast.While | ast.For | ast.AsyncFor,
        frontier: list[tuple[int, str]],
        loop: _LoopCtx | None,
    ) -> list[tuple[int, str]]:
        keyword = "while" if isinstance(stmt, ast.While) else "for"
        header = self._new_successor(frontier, label=f"{keyword}@{stmt.lineno}")
        self.blocks[header].stmts.append(stmt)

        loop_ctx = _LoopCtx(continue_target=header)
        body_frontier = self._build_seq(stmt.body, [(header, "true")], loop_ctx)
        self._link(body_frontier, header, "back")

        if stmt.orelse:
            else_frontier = self._build_seq(stmt.orelse, [(header, "false")], loop_ctx)
        else:
            exit_block = self._new_block("loop_exit")
            self._edge(header, exit_block, "false")
            else_frontier = [(exit_block, "fall")]

        # break 跳过 else 子句，连接到循环之后的第一个块
        self.pending_jumps.extend(loop_ctx.breaks)
        return else_frontier

    def _build_try(
        self,
        stmt: ast.Try,
        frontier: list[tuple[int, str]],
        loop: _LoopCtx | None,
    ) -> list[tuple[int, str]]:
        region_start = len(self.blocks)
        body_frontier = self._build_seq(stmt.body, frontier, loop)
        # 异常边只覆盖 try 体：orelse 中的异常不会被本 try 的 handler 捕获
        body_end = len(self.blocks)
        if stmt.orelse:
            body_frontier = self._build_seq(stmt.orelse, body_frontier, loop)
        region_blocks = [
            block_id
            for block_id in range(region_start, body_end)
            if self._can_raise(block_id)
        ]

        handler_entries: list[int] = []
        handler_frontier: list[tuple[int, str]] = []
        previous_entry: int | None = None
        for handler in stmt.handlers:
            entry = self._new_block(label=_handler_label(handler))
            handler_entries.append(entry)
            if previous_entry is not None:
                # 异常类型不匹配时落到下一个 handler
                self._edge(previous_entry, entry, "fall")
            handler_frontier.extend(
                self._build_seq(handler.body, [(entry, "fall")], loop)
            )
            previous_entry = entry

        if handler_entries:
            first_handler = handler_entries[0]
            for block_id in region_blocks:
                self._edge(block_id, first_handler, "except")
        unhandled_exit_kind = None

        if stmt.finalbody:
            final_block = self._new_block(label=f"finally@{stmt.lineno}")
            self._link(body_frontier + handler_frontier, final_block)
            if handler_entries:
                for block_id in region_blocks:
                    self._edge(block_id, first_handler, "except")
                # 所有 handler 都不匹配的异常：进入 finally 后向外传播
                self._edge(handler_entries[-1], final_block, "except")
            else:
                for block_id in region_blocks:
                    self._edge(block_id, final_block, "except")
            final_frontier = self._build_seq(stmt.finalbody, [(final_block, "fall")], loop)
            # 未处理异常经 finally 后向函数外传播（近似：单一出口边）
            self._record_exit_for(final_block, "raise")
            return final_frontier

        if handler_entries:
            # 没有匹配 handler 的异常向上传播
            self._edge(handler_entries[-1], self._ensure_exit(), "raise")
            return body_frontier + handler_frontier

        # 纯 try/else：异常直接向上传播
        return body_frontier

    def _can_raise(self, block_id: int) -> bool:
        """异常边只应挂在“可能抛出异常”的块上：排除出口块与已终止块。"""
        if block_id == self.exit_id:
            return False
        block = self.blocks[block_id]
        if any(isinstance(s, (ast.Return, ast.Raise)) for s in block.stmts):
            return False
        return not any(
            e.src == block_id and e.kind in ("return", "raise") for e in self.edges
        )

    def _ensure_exit(self) -> int:
        if self.exit_id is None:
            self.exit_id = self._new_block("exit")
        return self.exit_id

    def _record_exit_for(self, block: int, kind: str) -> None:
        self._edge(block, self._ensure_exit(), kind)


def _handler_label(handler: ast.ExceptHandler) -> str:
    if handler.type is None:
        return "except"
    try:
        return f"except {ast.unparse(handler.type)}"
    except Exception:
        return "except"


def _reachable_from(edges: list[Edge], start: int) -> set[int]:
    seen = {start}
    stack = [start]
    while stack:
        current = stack.pop()
        for edge in edges:
            if edge.src == current and edge.dst not in seen:
                seen.add(edge.dst)
                stack.append(edge.dst)
    return seen


def build_cfg(func: FunctionInfo) -> FunctionCFG:
    """为单个函数构建 CFG。"""
    if not isinstance(func.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        raise TypeError(f"不是函数节点：{func.qualname}")

    builder = _CFGBuilder()
    frontier = builder._build_seq(func.node.body, [(builder.entry, "fall")], None)

    if builder.exit_id is None:
        builder.exit_id = builder._new_block("exit")
    builder._link(frontier, builder.exit_id)
    builder._flush_pending(builder.exit_id)

    reachable = _reachable_from(builder.edges, builder.entry)
    unreachable = {b.id for b in builder.blocks} - reachable
    return FunctionCFG(
        function=func,
        blocks=builder.blocks,
        edges=builder.edges,
        entry=builder.entry,
        exit=builder.exit_id,
        unreachable=unreachable,
    )


def build_cfgs(index: ProjectIndex) -> list[FunctionCFG]:
    """为索引中的全部函数构建 CFG（按扫描顺序）。"""
    return [build_cfg(func) for func in index.iter_functions()]
