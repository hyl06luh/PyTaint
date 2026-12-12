"""过程内污点分析（M2）。

在 M1 的 CFG 上做前向 may 数据流：抽象域是“变量 → 污点标签集合”，
worklist 迭代到不动点。语义要点：

- 函数参数视为未污染（污点只来自 HTTP 请求对象）；
- 对简单变量的赋值是强更新（净化赋值会 kill 污点）；
- 对属性/下标目标的赋值合并到最左侧基础变量（容器级保守近似）；
- 净化函数调用返回干净值（kill）；其余调用把“接收者 + 实参”的污点
  传播给返回值（保守：``len(x)`` 也视为可能携带污点）；
- sink 只检查声明的敏感参数位置（如 ``execute`` 只看 SQL 字符串），
  因此参数化查询天然是负例；
- 过程间传播自 M3 接入，当前跨函数调用不传播（除接收者/实参规则外）。

已知近似详见 docs/design.md 5.1 与 docs/supported.md。
"""

from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass, field

from pytaint.analysis.lattice import EMPTY_TAINT, TaintLabel, TaintSet
from pytaint.frontend.cfg import FunctionCFG
from pytaint.models import builtin

__all__ = ["Finding", "analyze_function", "analyze_project"]

_PROPAGATING_EDGE_KINDS = frozenset({"fall", "true", "false", "back", "continue", "break", "except"})


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    sink: str
    vuln_type: str
    severity: str
    cwe: str
    source_site: str
    source_kind: str
    flow: str


class _State:
    """数据流事实：变量 → 污点集合，附 best-effort 的最近写入位置。"""

    __slots__ = ("vars", "sites")

    def __init__(self):
        self.vars: dict[str, TaintSet] = {}
        self.sites: dict[str, dict[TaintLabel, str]] = {}

    def copy(self) -> "_State":
        clone = _State()
        clone.vars = dict(self.vars)
        clone.sites = {var: dict(mapping) for var, mapping in self.sites.items()}
        return clone

    def merge(self, other: "_State") -> None:
        for var, labels in other.vars.items():
            self.vars[var] = self.vars.get(var, EMPTY_TAINT) | labels
        for var, mapping in other.sites.items():
            target = self.sites.setdefault(var, {})
            for label, site in mapping.items():
                target.setdefault(label, site)  # first-wins，保证不动点终止

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _State) and self.vars == other.vars


@dataclass
class _Context:
    cfg: FunctionCFG
    file: str
    findings: list[Finding] = field(default_factory=list)
    seen: set[tuple[str, int, str, str]] = field(default_factory=set)

    def site(self, lineno: int) -> str:
        return f"{self.file}:{lineno}"


def _dotted(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        if base is None:
            return None
        return f"{base}.{node.attr}"
    return None


def _base_name(node: ast.AST) -> str | None:
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    if isinstance(node, ast.Name):
        return node.id
    return None


def _first_var(node: ast.AST) -> str | None:
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            return child.id
    return None


def _label(ctx: _Context, lineno: int, kind: str) -> TaintLabel:
    return TaintLabel(site=ctx.site(lineno), kind=kind)


def _record_provenance(state: _State, var: str, labels: TaintSet, site: str) -> None:
    mapping = state.sites.setdefault(var, {})
    for label in labels:
        mapping.setdefault(label, site)


def _assign_target(
    target: ast.AST,
    taint: TaintSet,
    state: _State,
    ctx: _Context,
    lineno: int,
) -> None:
    site = ctx.site(lineno)
    if isinstance(target, ast.Name):
        state.vars[target.id] = taint  # 强更新：净化赋值会 kill
        if taint:
            _record_provenance(state, target.id, taint, site)
        else:
            state.sites.pop(target.id, None)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for element in target.elts:
            _assign_target(element, taint, state, ctx, lineno)
    elif isinstance(target, ast.Starred):
        _assign_target(target.value, taint, state, ctx, lineno)
    elif isinstance(target, (ast.Attribute, ast.Subscript)):
        base = _base_name(target)
        if base is None:
            return
        # 容器级保守近似：写字段视为污染基础变量；已有污点不会被清理
        state.vars[base] = state.vars.get(base, EMPTY_TAINT) | taint
        if taint:
            _record_provenance(state, base, taint, site)


def _expr_taint(
    expr: ast.AST | None,
    state: _State,
    ctx: _Context,
    lineno: int,
) -> TaintSet:
    if expr is None or isinstance(expr, ast.Constant):
        return EMPTY_TAINT
    if isinstance(expr, ast.Name):
        if isinstance(expr.ctx, ast.Load):
            return state.vars.get(expr.id, EMPTY_TAINT)
        return EMPTY_TAINT
    if isinstance(expr, ast.Attribute):
        result: TaintSet = EMPTY_TAINT
        dotted = _dotted(expr)
        if dotted and builtin.is_source_attr(dotted):
            result |= {_label(ctx, lineno, dotted)}
        if expr.value is not None:
            result |= _expr_taint(expr.value, state, ctx, lineno)
        return result
    if isinstance(expr, ast.Call):
        return _call_taint(expr, state, ctx, lineno)
    if isinstance(expr, ast.NamedExpr):
        taint = _expr_taint(expr.value, state, ctx, lineno)
        _assign_target(expr.target, taint, state, ctx, lineno)
        return taint
    if isinstance(expr, ast.Lambda):
        return EMPTY_TAINT  # 不分析 lambda 体（M2 边界）
    if isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
        # 近似：不理解推导式内的绑定，保守合并 iter 与元素表达式
        taint: TaintSet = EMPTY_TAINT
        for generator in getattr(expr, "generators", []):
            taint |= _expr_taint(generator.iter, state, ctx, lineno)
        taint |= _expr_taint(getattr(expr, "elt", None), state, ctx, lineno)
        if isinstance(expr, ast.DictComp):
            taint |= _expr_taint(expr.key, state, ctx, lineno)
        return taint
    # 其余表达式（BinOp/BoolOp/IfExp/Subscript/JoinedStr/Starred/...）：
    # 污点从子表达式并集传播
    result = EMPTY_TAINT
    for child in ast.iter_child_nodes(expr):
        if isinstance(child, ast.expr):
            result |= _expr_taint(child, state, ctx, lineno)
    return result


def _call_taint(call: ast.Call, state: _State, ctx: _Context, lineno: int) -> TaintSet:
    dotted = _dotted(call.func) or ""
    if builtin.is_sanitizer_call(dotted):
        return EMPTY_TAINT  # kill
    if builtin.is_source_call(dotted):
        return {_label(ctx, lineno, dotted)}

    # sink 检查对任何位置出现的调用生效（含嵌套在表达式里的调用）
    _check_sink(call, dotted, state, ctx, lineno)

    result: TaintSet = EMPTY_TAINT
    if isinstance(call.func, ast.Attribute):
        result |= _expr_taint(call.func.value, state, ctx, lineno)
    elif isinstance(call.func, ast.Name):
        result |= state.vars.get(call.func.id, EMPTY_TAINT)
    for arg in call.args:
        result |= _expr_taint(arg, state, ctx, lineno)
    for keyword in call.keywords:
        result |= _expr_taint(keyword.value, state, ctx, lineno)
    return result


def _check_sink(
    call: ast.Call,
    dotted: str,
    state: _State,
    ctx: _Context,
    lineno: int,
) -> None:
    info = builtin.sink_info(dotted)
    if info is None:
        return
    pattern, vuln, severity, cwe, positions = info

    sensitive: list[ast.AST] = []
    for index, arg in enumerate(call.args):
        if positions is None or index in positions:
            sensitive.append(arg)
    if positions is None:
        for keyword in call.keywords:
            sensitive.append(keyword.value)

    tainted = EMPTY_TAINT
    for arg in sensitive:
        tainted |= _expr_taint(arg, state, ctx, lineno)
    if not tainted:
        return

    label = min(tainted, key=lambda item: (item.site, item.kind))
    flow = f"{label.site}({label.kind})"
    last_site = None
    for mapping in state.sites.values():
        if label in mapping:
            last_site = mapping[label]
            break
    if last_site and last_site != label.site:
        flow += f" -> {last_site}"
    flow += f" -> {ctx.site(lineno)}({pattern})"

    key = (ctx.file, lineno, pattern, label.site)
    if key in ctx.seen:
        return
    ctx.seen.add(key)
    ctx.findings.append(
        Finding(
            file=ctx.file,
            line=lineno,
            sink=_dotted(call.func) or pattern,
            vuln_type=vuln,
            severity=severity,
            cwe=cwe,
            source_site=label.site,
            source_kind=label.kind,
            flow=flow,
        )
    )


def _exec_stmt(stmt: ast.stmt, state: _State, ctx: _Context) -> None:
    if isinstance(stmt, ast.Assign):
        taint = _expr_taint(stmt.value, state, ctx, stmt.lineno)
        for target in stmt.targets:
            _assign_target(target, taint, state, ctx, stmt.lineno)
    elif isinstance(stmt, ast.AugAssign):
        taint = _expr_taint(stmt.value, state, ctx, stmt.lineno)
        if isinstance(stmt.target, ast.Name):
            current = state.vars.get(stmt.target.id, EMPTY_TAINT)
            _assign_target(stmt.target, current | taint, state, ctx, stmt.lineno)
        else:
            _assign_target(stmt.target, taint, state, ctx, stmt.lineno)
    elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
        taint = _expr_taint(stmt.value, state, ctx, stmt.lineno)
        _assign_target(stmt.target, taint, state, ctx, stmt.lineno)
    elif isinstance(stmt, ast.Expr):
        _expr_taint(stmt.value, state, ctx, stmt.lineno)
    elif isinstance(stmt, ast.Return):
        _expr_taint(stmt.value, state, ctx, stmt.lineno)
    elif isinstance(stmt, ast.Raise):
        _expr_taint(stmt.exc, state, ctx, stmt.lineno)
        _expr_taint(stmt.cause, state, ctx, stmt.lineno)
    elif isinstance(stmt, ast.Assert):
        _expr_taint(stmt.test, state, ctx, stmt.lineno)
        _expr_taint(stmt.msg, state, ctx, stmt.lineno)
    elif isinstance(stmt, (ast.For, ast.AsyncFor)):
        taint = _expr_taint(stmt.iter, state, ctx, stmt.lineno)
        _assign_target(stmt.target, taint, state, ctx, stmt.lineno)
    elif isinstance(stmt, (ast.While, ast.If)):
        _expr_taint(stmt.test, state, ctx, stmt.lineno)
    elif isinstance(stmt, (ast.With, ast.AsyncWith)):
        for item in stmt.items:
            taint = _expr_taint(item.context_expr, state, ctx, stmt.lineno)
            if item.optional_vars is not None:
                _assign_target(item.optional_vars, taint, state, ctx, stmt.lineno)
    elif isinstance(stmt, ast.Delete):
        for target in stmt.targets:
            if isinstance(target, ast.Name):
                state.vars.pop(target.id, None)
                state.sites.pop(target.id, None)
    # Import / Pass / match / 嵌套定义等：M2 不产生污点事实


def analyze_function(cfg: FunctionCFG) -> list[Finding]:
    """在函数 CFG 上求不动点，返回污点发现列表。"""
    ctx = _Context(cfg=cfg, file=cfg.function.file or "<unknown>")

    outs: dict[int, _State] = {}
    queue: deque[int] = deque([cfg.entry])
    while queue:
        block_id = queue.popleft()
        state = _State()
        for pred in cfg.predecessors(block_id):
            if pred in outs:
                state.merge(outs[pred])
        for stmt in cfg.blocks[block_id].stmts:
            _exec_stmt(stmt, state, ctx)

        previous = outs.get(block_id)
        if previous is not None and previous == state:
            continue
        outs[block_id] = state
        for edge in cfg.edges:
            if edge.src == block_id and edge.kind in _PROPAGATING_EDGE_KINDS:
                queue.append(edge.dst)

    return ctx.findings


def analyze_project(
    index,
    cfgs: list[FunctionCFG] | None = None,
) -> list[Finding]:
    """对索引中的全部函数做过程内分析（过程间传播自 M3 接入）。"""
    if cfgs is None:
        from pytaint.frontend.cfg import build_cfgs

        cfgs = build_cfgs(index)
    findings: list[Finding] = []
    for cfg in cfgs:
        findings.extend(analyze_function(cfg))
    return findings
