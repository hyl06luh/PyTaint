"""污点分析引擎：过程内（M2）+ 过程间摘要（M3）。

在 M1 的 CFG 上做前向 may 数据流：抽象域是“变量 → 污点标签集合”，
worklist 迭代到不动点。语义要点：

- 函数参数视为未污染（污点只来自 HTTP 请求对象）；
- 对简单变量的赋值是强更新（净化赋值会 kill 污点）；
- 属性与常量下标按访问路径区分（M11 字段敏感）：写 ``obj.a`` 只更新
  ``obj.a``，不影响兄弟字段；动态下标（``x[i]``）按容器级口径合并，
  合并到最左侧基础变量；
- 容器字面量（常量键 Dict、无 Starred 的 List/Tuple）的元素按字段路径
  落位，等长解包赋值先对右侧整体求值再逐元素写入（M12）；
- 净化函数调用返回干净值（kill）；其余调用把“接收者 + 实参”的污点
  传播给返回值（统一规则；安全内置调用见 docs/supported.md 第 7 节）；
- sink 只检查声明的敏感参数位置（如 ``execute`` 只看 SQL 字符串），
  因此参数化查询天然是负例。

M3 过程间：

- 项目内函数按“名字末段”建立调用索引（无类型信息，方法调用同样匹配）；
- 函数摘要 = 哪些位置参数/内部 source 能到达返回值、哪些位置参数能到达
  内部 sink（含 sink 位点）；整项目迭代求摘要不动点后，再做一次收集
  findings 的最终遍；
- 模块级 import 别名被解析（``from os import system as cmd`` 的调用
  仍能命中 ``os.system``）；链式调用（``get_conn().cursor().execute``）
  按属性名末段匹配 sink。

建模口径详见 docs/design.md 5.5/6.1 与 docs/supported.md 第 7 节。
"""

from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass, field

from pytaint.analysis.lattice import EMPTY_TAINT, TaintLabel, TaintSet
from pytaint.analysis.summary import (
    EMPTY_SUMMARY,
    FuncSummary,
    SinkSite,
    build_internal_index,
    merge_summaries,
)
from pytaint.frontend.cfg import FunctionCFG
from pytaint.models.rules import RuleSet, default_ruleset

__all__ = ["Finding", "analyze_function", "analyze_project"]

_PROPAGATING_EDGE_KINDS = frozenset(
    {"fall", "true", "false", "back", "continue", "break", "except"}
)
_PARAM_PREFIX = "param#"
_RECEIVER_KIND = "receiver"
_MAX_HOPS = 8


def _is_symbolic(label: TaintLabel) -> bool:
    """符号标签：参数标签或方法接收者标签（不属于具体 source）。"""
    return label.kind.startswith(_PARAM_PREFIX) or label.kind == _RECEIVER_KIND


def _clip_middles(middles: list[str], reserved: int) -> list[str]:
    """保留最近的中间跳点，使 ``source + middles + reserved`` ≤ 8 跳。"""
    budget = max(0, _MAX_HOPS - 1 - reserved)
    return middles[-budget:] if budget else []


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
    hops: tuple[str, ...] = ()


class _State:
    """数据流事实：变量 → 污点集合，附 best-effort 的最近写入位置。"""

    __slots__ = ("vars", "paths")

    def __init__(self):
        self.vars: dict[str, TaintSet] = {}
        # 每个污点标签的传播链（site 序列，首元素为 source 位置）
        self.paths: dict[TaintLabel, tuple[str, ...]] = {}

    def copy(self) -> "_State":
        clone = _State()
        clone.vars = dict(self.vars)
        clone.paths = dict(self.paths)
        return clone

    def merge(self, other: "_State") -> None:
        for var, labels in other.vars.items():
            self.vars[var] = self.vars.get(var, EMPTY_TAINT) | labels
        for label, chain in other.paths.items():
            current = self.paths.get(label)
            if current is None or len(chain) > len(current) or (
                len(chain) == len(current) and chain < current
            ):
                self.paths[label] = chain  # 保留更长的链，保证报告信息量

    def read_path(self, path: str) -> TaintSet:
        """读取访问路径：自身 ∪ 后代（读整个对象含字段）∪ 祖先直接污点。"""
        result: TaintSet = EMPTY_TAINT
        for key, labels in self.vars.items():
            if _is_prefix(path, key) or _is_prefix(key, path):
                result |= labels
        return result

    def write_path(self, path: str, taint: TaintSet) -> None:
        """强更新访问路径：替换路径并清除其后代，兄弟路径与祖先直接污点保留。"""
        for key in [item for item in self.vars if _is_descendant(item, path)]:
            del self.vars[key]
        if taint:
            self.vars[path] = taint
        else:
            self.vars.pop(path, None)

    def delete_path(self, path: str) -> None:
        """删除访问路径及其后代（``del x`` / ``del x.a``）。"""
        for key in [item for item in self.vars if _is_prefix(path, item)]:
            del self.vars[key]

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _State) and self.vars == other.vars


@dataclass
class _Context:
    cfg: FunctionCFG
    file: str
    qualname: str
    aliases: dict[str, str]
    internal: dict[str, list[FunctionCFG]]
    summaries: dict[str, FuncSummary]
    rules: RuleSet
    collect: bool
    seen: set
    findings: list[Finding] = field(default_factory=list)
    # 摘要收集：return 语句处的污点标签；param -> 内部 sink 位点
    return_taint: set[TaintLabel] = field(default_factory=set)
    param_sinks: dict[int, set[SinkSite]] = field(default_factory=dict)
    receiver_sinks: set[SinkSite] = field(default_factory=set)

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


def _resolve(dotted: str | None, aliases: dict[str, str]) -> str | None:
    """把 import 别名解析为完整点分名（只替换首段）。"""
    if not dotted:
        return dotted
    head, sep, rest = dotted.partition(".")
    target = aliases.get(head)
    if target is None:
        return dotted
    return f"{target}.{rest}" if rest else target


def _base_name(node: ast.AST) -> str | None:
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    if isinstance(node, ast.Name):
        return node.id
    return None


def _const_key(node: ast.AST) -> str | None:
    """常量下标键的规范文本（字符串/非负整数）。

    负整数下标在序列上从尾部计数、在字典上又是普通键，静态无法区分，
    因此按动态下标处理（回退容器级口径），保证列表字段化后 ``arr[-1]`` 仍被覆盖。
    """
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            return repr(node.value)
        if (
            isinstance(node.value, int)
            and not isinstance(node.value, bool)
            and node.value >= 0
        ):
            return repr(node.value)
    return None


def _access_path(node: ast.AST) -> str | None:
    """把 Name / Attribute / 常量下标表达式转换为访问路径；无法定名返回 None。"""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _access_path(node.value)
        return f"{base}.{node.attr}" if base is not None else None
    if isinstance(node, ast.Subscript):
        base = _access_path(node.value)
        key = _const_key(node.slice)
        if base is None or key is None:
            return None
        return f"{base}[{key}]"
    return None


def _is_prefix(short: str, key: str) -> bool:
    """``short`` 是否为 ``key`` 的访问路径前缀（同路径或祖先路径）。"""
    return key == short or key.startswith((short + ".", short + "["))


def _is_descendant(key: str, path: str) -> bool:
    return key.startswith((path + ".", path + "["))


def _is_direct_callable(node: ast.AST) -> bool:
    """只有“直接可调用形式”才按项目内函数解析。

    ``f()`` / ``module.f()`` / ``self.f()`` 走摘要；``open(p).read()`` 这类
    在表达式结果上取方法的形式不解析（接收者可能是任意对象）。
    """
    if isinstance(node, ast.Name):
        return True
    if isinstance(node, ast.Attribute):
        return isinstance(node.value, ast.Name)
    return False


def _label(ctx: _Context, lineno: int, kind: str) -> TaintLabel:
    return TaintLabel(site=ctx.site(lineno), kind=kind)


def _record_paths(state: _State, labels: TaintSet, site: str) -> None:
    """把赋值点追加到每个标签的传播链（去重相邻重复，长度封顶）。"""
    for label in labels:
        previous = state.paths.get(label, (label.site,))
        if previous[-1] == site:
            continue
        chain = tuple(dict.fromkeys(previous + (site,)))  # 保序去重
        if len(chain) > _MAX_HOPS:
            chain = (chain[0],) + chain[-_MAX_HOPS + 1:]
        state.paths[label] = chain


def _assign_target(
    target: ast.AST,
    taint: TaintSet,
    state: _State,
    ctx: _Context,
    lineno: int,
) -> None:
    site = ctx.site(lineno)
    if isinstance(target, ast.Name):
        # 强更新：净化赋值会 kill；重绑变量时旧对象的字段路径一并清除
        state.write_path(target.id, taint)
        if taint:
            _record_paths(state, taint, site)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for element in target.elts:
            _assign_target(element, taint, state, ctx, lineno)
    elif isinstance(target, ast.Starred):
        _assign_target(target.value, taint, state, ctx, lineno)
    elif isinstance(target, (ast.Attribute, ast.Subscript)):
        path = _access_path(target)
        if path is not None:
            # M11 字段敏感：属性/常量下标按访问路径强更新，兄弟字段不受影响
            state.write_path(path, taint)
        else:
            base = _base_name(target)
            if base is None:
                return
            # 动态下标（如 x[i]）：无法定位字段，按容器级整体口径合并
            state.vars[base] = state.vars.get(base, EMPTY_TAINT) | taint
        if taint:
            _record_paths(state, taint, site)


def _source_attr_taint(node: ast.AST, ctx: _Context, lineno: int) -> TaintSet:
    """沿属性/下标链识别 source 属性标签（不读取变量状态）。

    字段敏感读取只查访问路径；``request.args["q"]`` 这类以 source 属性为
    根的下标/属性链仍需显式识别 source，否则会遗漏该 source。
    """
    result: TaintSet = EMPTY_TAINT
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        if isinstance(node, ast.Attribute):
            orig = _dotted(node)
            resolved = _resolve(orig, ctx.aliases)
            if resolved and ctx.rules.is_source_attr(resolved):
                result |= {_label(ctx, lineno, orig or resolved)}
            node = node.value
        else:
            node = node.value
    return result


def _store_path(
    state: _State,
    path: str,
    taint: TaintSet,
    ctx: _Context,
    lineno: int,
) -> None:
    """写入访问路径并记录传播链（空污点即清除该路径及其后代）。"""
    state.write_path(path, taint)
    if taint:
        _record_paths(state, taint, ctx.site(lineno))


def _literal_fields(
    expr: ast.AST,
    state: _State,
    ctx: _Context,
    lineno: int,
) -> tuple[dict[str, TaintSet], TaintSet] | None:
    """结构化字面量 → (字段路径后缀 → 污点, 基础变量兜底污点)。

    仅处理常量键 Dict 与不含 Starred 的 List/Tuple；其它表达式返回 None，
    由调用方按整体污点处理。元素表达式在此时求值（保留 sink 检查等副作用）。
    """
    if isinstance(expr, ast.Dict):
        fields: dict[str, TaintSet] = {}
        base: TaintSet = EMPTY_TAINT
        for key_node, value_node in zip(expr.keys, expr.values):
            if key_node is None:  # **spread：内容未知，退回基础变量
                base |= _expr_taint(value_node, state, ctx, lineno)
                continue
            key = _const_key(key_node)
            if key is None:
                _expr_taint(key_node, state, ctx, lineno)  # 键表达式求值（副作用）
                base |= _expr_taint(value_node, state, ctx, lineno)
                continue
            nested = _literal_fields(value_node, state, ctx, lineno)
            if nested is None:
                fields[f"[{key}]"] = _expr_taint(value_node, state, ctx, lineno)
                continue
            child_fields, child_base = nested
            for suffix, taint in child_fields.items():
                fields[f"[{key}]{suffix}"] = taint
            if child_base:
                fields[f"[{key}]"] = fields.get(f"[{key}]", EMPTY_TAINT) | child_base
        return fields, base
    if isinstance(expr, (ast.List, ast.Tuple)):
        if any(isinstance(element, ast.Starred) for element in expr.elts):
            return None
        fields = {}
        for index, element in enumerate(expr.elts):
            nested = _literal_fields(element, state, ctx, lineno)
            if nested is None:
                fields[f"[{index}]"] = _expr_taint(element, state, ctx, lineno)
                continue
            child_fields, child_base = nested
            for suffix, taint in child_fields.items():
                fields[f"[{index}]{suffix}"] = taint
            if child_base:
                fields[f"[{index}]"] = fields.get(f"[{index}]", EMPTY_TAINT) | child_base
        return fields, EMPTY_TAINT
    return None


def _evaluate_value(
    value: ast.AST,
    state: _State,
    ctx: _Context,
    lineno: int,
) -> tuple[dict[str, TaintSet] | None, TaintSet, TaintSet]:
    """求值并返回 (字段路径后缀 → 污点 或 None, 基础兜底污点, 整体并集污点)。"""
    nested = _literal_fields(value, state, ctx, lineno)
    if nested is None:
        taint = _expr_taint(value, state, ctx, lineno)
        return None, taint, taint
    fields, base = nested
    union = base
    for taint in fields.values():
        union |= taint
    return fields, base, union


def _assign_value(
    target: ast.AST,
    fields: dict[str, TaintSet] | None,
    base: TaintSet,
    union: TaintSet,
    state: _State,
    ctx: _Context,
    lineno: int,
) -> None:
    """把已求值的值落到目标：可定名目标且值有结构时按字段路径写入。"""
    path = _access_path(target)
    if fields is not None and path is not None:
        _store_path(state, path, base, ctx, lineno)
        for suffix, taint in fields.items():
            if taint:
                state.write_path(path + suffix, taint)
                _record_paths(state, taint, ctx.site(lineno))
        return
    _assign_target(target, union, state, ctx, lineno)


def _unpackable_pair(target: ast.AST, value: ast.AST) -> bool:
    return (
        isinstance(target, (ast.Tuple, ast.List))
        and isinstance(value, (ast.Tuple, ast.List))
        and len(target.elts) == len(value.elts)
        and not any(isinstance(item, ast.Starred) for item in target.elts)
        and not any(isinstance(item, ast.Starred) for item in value.elts)
    )


def _starred_target_index(target: ast.AST) -> int | None:
    """目标中恰好一个 Starred 时返回其下标（M14）。"""
    if not isinstance(target, (ast.Tuple, ast.List)):
        return None
    indexes = [
        index for index, item in enumerate(target.elts) if isinstance(item, ast.Starred)
    ]
    return indexes[0] if len(indexes) == 1 else None


def _assign_expression(
    target: ast.AST,
    value: ast.AST,
    state: _State,
    ctx: _Context,
    lineno: int,
) -> None:
    """赋值入口（M12）：先整体求值再落位，支持字面量字段与逐元素解包。"""
    starred = _starred_target_index(target)
    if (
        starred is not None
        and isinstance(value, (ast.Tuple, ast.List))
        and not any(isinstance(item, ast.Starred) for item in value.elts)
        and len(value.elts) >= len(target.elts) - 1
    ):
        # M14 星号解包：右侧先全部求值，再按前缀 / 星号（剩余元素并集）/ 后缀落位
        evaluated = [_evaluate_value(item, state, ctx, lineno) for item in value.elts]
        suffix_count = len(target.elts) - starred - 1
        split = len(evaluated) - suffix_count
        for element_target, (fields, base, union) in zip(
            target.elts[:starred], evaluated[:starred]
        ):
            _assign_value(element_target, fields, base, union, state, ctx, lineno)
        for element_target, (fields, base, union) in zip(
            target.elts[starred + 1 :], evaluated[split:]
        ):
            _assign_value(element_target, fields, base, union, state, ctx, lineno)
        rest_taint: TaintSet = EMPTY_TAINT
        for _fields, _base, union in evaluated[starred:split]:
            rest_taint |= union
        _assign_target(target.elts[starred], rest_taint, state, ctx, lineno)
        return
    if _unpackable_pair(target, value):
        # 右侧全部求值完再写目标，保证 `a, b = b, a` 的交换语义
        evaluated = [_evaluate_value(item, state, ctx, lineno) for item in value.elts]
        for element_target, (fields, base, union) in zip(target.elts, evaluated):
            _assign_value(element_target, fields, base, union, state, ctx, lineno)
        return
    if (
        isinstance(target, (ast.Tuple, ast.List))
        and len(target.elts) > 0
        and not any(isinstance(item, ast.Starred) for item in target.elts)
    ):
        value_path = _access_path(value)
        if value_path is not None:
            # 变量解包：按常量下标字段逐元素读取（如 pair = ("ok", q); a, b = pair）
            indexed = [
                state.read_path(f"{value_path}[{index}]")
                for index in range(len(target.elts))
            ]
            for element_target, taint in zip(target.elts, indexed):
                _assign_target(element_target, taint, state, ctx, lineno)
            return
    fields, base, union = _evaluate_value(value, state, ctx, lineno)
    _assign_value(target, fields, base, union, state, ctx, lineno)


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
            return state.read_path(expr.id)
        return EMPTY_TAINT
    if isinstance(expr, ast.Attribute):
        # 标签 kind 保留用户书写形式（显示友好），匹配用解析后的名字
        result: TaintSet = _source_attr_taint(expr, ctx, lineno)
        path = _access_path(expr)
        if path is not None:
            result |= state.read_path(path)
        elif expr.value is not None:
            # 无法静态定名（如 foo().bar）：退回对接收者表达式求值
            result |= _expr_taint(expr.value, state, ctx, lineno)
        return result
    if isinstance(expr, ast.Subscript):
        index_taint = _expr_taint(expr.slice, state, ctx, lineno)
        path = _access_path(expr)
        if path is not None:
            return state.read_path(path) | index_taint | _source_attr_taint(
                expr.value, ctx, lineno
            )
        # 动态下标：无法定位字段，读取整个基础变量（容器级口径）
        return _expr_taint(expr.value, state, ctx, lineno) | index_taint
    if isinstance(expr, ast.Call):
        return _call_taint(expr, state, ctx, lineno)
    if isinstance(expr, ast.NamedExpr):
        fields, base, union = _evaluate_value(expr.value, state, ctx, lineno)
        _assign_value(expr.target, fields, base, union, state, ctx, lineno)
        return union
    if isinstance(expr, ast.Lambda):
        return EMPTY_TAINT  # 不分析 lambda 体（边界）
    if isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
        # 推导式：不展开内部绑定，合并 iter 与元素表达式
        taint: TaintSet = EMPTY_TAINT
        for generator in getattr(expr, "generators", []):
            taint |= _expr_taint(generator.iter, state, ctx, lineno)
        taint |= _expr_taint(getattr(expr, "elt", None), state, ctx, lineno)
        if isinstance(expr, ast.DictComp):
            taint |= _expr_taint(expr.key, state, ctx, lineno)
        return taint
    # 其余表达式（BinOp/BoolOp/IfExp/JoinedStr/Starred/...）：
    # 污点从子表达式并集传播
    result = EMPTY_TAINT
    for child in ast.iter_child_nodes(expr):
        if isinstance(child, ast.expr):
            result |= _expr_taint(child, state, ctx, lineno)
    return result


def _call_taint(call: ast.Call, state: _State, ctx: _Context, lineno: int) -> TaintSet:
    orig = _dotted(call.func)
    dotted = _resolve(orig, ctx.aliases)
    leaf = dotted.rsplit(".", 1)[-1] if dotted else (
        call.func.attr if isinstance(call.func, ast.Attribute) else None
    )

    if dotted and ctx.rules.is_sanitizer_call(dotted):
        return EMPTY_TAINT  # kill
    if dotted and ctx.rules.is_source_call(dotted):
        return {_label(ctx, lineno, orig or dotted)}

    # sink 检查对任何位置出现的调用生效（含嵌套在表达式里的调用）；
    # 链式调用（点分名缺失）退化为属性名末段匹配
    _check_sink(call, dotted, leaf, state, ctx, lineno)

    # 项目内函数：按摘要做过程间传播（仅直接可调用形式，避免 .read() 之类
    # 与同名用户函数碰撞后吞掉接收者求值）
    if leaf and leaf in ctx.internal and _is_direct_callable(call.func):
        return _internal_call_result(call, leaf, state=state, ctx=ctx, lineno=lineno)

    result: TaintSet = EMPTY_TAINT
    if isinstance(call.func, ast.Attribute):
        result |= _expr_taint(call.func.value, state, ctx, lineno)
    elif isinstance(call.func, ast.Name):
        result |= state.read_path(call.func.id)
    for arg in call.args:
        result |= _expr_taint(arg, state, ctx, lineno)
    for keyword in call.keywords:
        result |= _expr_taint(keyword.value, state, ctx, lineno)
    return result


def _resolve_internal_candidates(
    func: ast.AST,
    leaf: str,
    ctx: _Context,
) -> list[FunctionCFG]:
    """按调用形态缩小同名候选（M14）。

    - ``self.method()`` / ``cls.method()``：优先当前类（qualname 前缀）内的方法；
    - 裸名 ``f()``：优先同文件内的函数；
    - 其它情况（无类内/同文件候选）退回按名字末段合并的全部候选。
    """
    candidates = list(ctx.internal.get(leaf, []))
    if not candidates:
        return candidates
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        if func.value.id in ("self", "cls") and "." in ctx.qualname:
            owner = ctx.qualname.rsplit(".", 1)[0]
            scoped = [
                cfg
                for cfg in candidates
                if cfg.function.qualname.startswith(owner + ".")
            ]
            if scoped:
                return scoped
    elif isinstance(func, ast.Name):
        scoped = [cfg for cfg in candidates if cfg.function.file == ctx.file]
        if scoped:
            return scoped
    return candidates


def _internal_call_result(
    call: ast.Call,
    leaf: str,
    state: _State,
    ctx: _Context,
    lineno: int,
) -> TaintSet:
    """用 callee 摘要处理对项目内函数的调用（上下文不敏感）。"""
    arg_taints = [_expr_taint(arg, state, ctx, lineno) for arg in call.args]
    # 接收者仍需先求值：其中的嵌套调用（如 open(p).method()）不能漏检；
    # 其污点经摘要的 receiver_sinks / return_receiver 传播（M9）
    receiver_taint: TaintSet = EMPTY_TAINT
    if isinstance(call.func, ast.Attribute):
        receiver_taint = _expr_taint(call.func.value, state, ctx, lineno)
    # 关键字实参：先求值（其中的 sink 与赋值副作用不能漏），
    # 再按形参名映射到位置参数下标（需要摘要的 param_names）
    kw_taints: list[tuple[str | None, TaintSet]] = []
    for keyword in call.keywords:
        kw_taints.append((keyword.arg, _expr_taint(keyword.value, state, ctx, lineno)))

    candidates = _resolve_internal_candidates(call.func, leaf, ctx)
    summary = merge_summaries(
        [ctx.summaries.get(cfg.function.qualname, EMPTY_SUMMARY) for cfg in candidates]
    )
    for name, taint in kw_taints:
        if name and name in summary.param_names:
            index = summary.param_names.index(name)
            while len(arg_taints) <= index:
                arg_taints.append(EMPTY_TAINT)
            arg_taints[index] |= taint

    result: TaintSet = EMPTY_TAINT
    for index in summary.return_params:
        if index < len(arg_taints):
            result |= arg_taints[index]
    result |= summary.return_concrete
    if summary.return_receiver:
        result |= receiver_taint

    # 摘要传递组合：callee 的“参数→sink”位点继承给 caller 的对应参数，
    # 两跳及以上的调用链（handle -> middle -> run）才能收敛
    for param_index, sites in summary.param_sinks.items():
        if param_index >= len(arg_taints):
            continue
        for label in arg_taints[param_index]:
            if label.kind.startswith(_PARAM_PREFIX):
                caller_index = int(label.kind[len(_PARAM_PREFIX):])
                ctx.param_sinks.setdefault(caller_index, set()).update(sites)
            elif label.kind == _RECEIVER_KIND:
                # 把 self 作为实参传入 callee：callee 的该参数 sink 归到本方法的接收者
                ctx.receiver_sinks.update(sites)

    # 接收者传递组合：callee 的“接收者→sink”位点继承给 caller 的接收者
    if summary.receiver_sinks:
        for label in receiver_taint:
            if label.kind == _RECEIVER_KIND:
                ctx.receiver_sinks.update(summary.receiver_sinks)

    if ctx.collect:
        caller_site = ctx.site(lineno)
        for param_index, sites in summary.param_sinks.items():
            if param_index >= len(arg_taints):
                continue
            concrete = {
                label for label in arg_taints[param_index] if not _is_symbolic(label)
            }
            if not concrete:
                continue
            source = min(concrete, key=lambda item: (item.site, item.kind))
            _emit_callee_findings(ctx, source, sites, leaf, caller_site, state)
        if summary.receiver_sinks:
            concrete = {label for label in receiver_taint if not _is_symbolic(label)}
            if concrete:
                source = min(concrete, key=lambda item: (item.site, item.kind))
                _emit_callee_findings(
                    ctx, source, summary.receiver_sinks, leaf, caller_site, state
                )
    return result


def _emit_callee_findings(ctx, source, sites, leaf, caller_site, state) -> None:
    """在调用点把 callee 的内部 sink 位点落成 Finding（source 来自调用方）。"""
    source_chain = state.paths.get(source, (source.site,))
    middles = _clip_middles(
        [hop for hop in source_chain if hop != source.site], reserved=2
    )  # source + middles + caller + sink
    for site in sites:
        key = (site.file, site.line, site.sink, source.site, caller_site)
        if key in ctx.seen:
            continue
        ctx.seen.add(key)
        flow = f"{source.site}({source.kind})"
        for hop in middles:
            flow += f" -> {hop}"
        flow += f" -> {caller_site}({leaf}) -> {site.file}:{site.line}({site.sink})"
        hops = tuple([source.site] + middles + [caller_site, f"{site.file}:{site.line}"])
        ctx.findings.append(
            Finding(
                file=site.file,
                line=site.line,
                sink=site.sink,
                vuln_type=site.vuln_type,
                severity=site.severity,
                cwe=site.cwe,
                source_site=source.site,
                source_kind=source.kind,
                flow=flow,
                hops=hops,
            )
        )


def _check_sink(
    call: ast.Call,
    dotted: str | None,
    leaf: str | None,
    state: _State,
    ctx: _Context,
    lineno: int,
) -> None:
    info = None
    sink_name = None
    for candidate in (dotted, leaf):
        if not candidate:
            continue
        info = ctx.rules.sink_info(candidate)
        if info is not None:
            # sink 名优先用解析后的完整点分名（如 from os import system as cmd
            # 的调用应报告 os.system），其次调用名末段，最后是规则模式
            sink_name = dotted or candidate
            break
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

    # 参数 / 接收者污点进入 callee 内部 sink：记录到摘要
    site = SinkSite(
        file=ctx.file,
        line=lineno,
        sink=sink_name or pattern,
        vuln_type=vuln,
        severity=severity,
        cwe=cwe,
    )
    for label in tainted:
        if label.kind.startswith(_PARAM_PREFIX):
            param_index = int(label.kind[len(_PARAM_PREFIX):])
            ctx.param_sinks.setdefault(param_index, set()).add(site)
        elif label.kind == _RECEIVER_KIND:
            ctx.receiver_sinks.add(site)

    concrete = {label for label in tainted if not _is_symbolic(label)}
    if not concrete or not ctx.collect:
        return

    label = min(concrete, key=lambda item: (item.site, item.kind))
    chain = state.paths.get(label, (label.site,))
    middles = [hop for hop in chain if hop != label.site]
    middles = _clip_middles(middles, reserved=1)  # source + middles + sink
    flow = f"{label.site}({label.kind})"
    for hop in middles:
        flow += f" -> {hop}"
    sink_site = ctx.site(lineno)
    flow += f" -> {sink_site}({sink_name or pattern})"
    hops = tuple([label.site] + middles + [sink_site])

    key = (ctx.file, lineno, sink_name or pattern, label.site)
    if key in ctx.seen:
        return
    ctx.seen.add(key)
    ctx.findings.append(
        Finding(
            file=ctx.file,
            line=lineno,
            sink=sink_name or pattern,
            vuln_type=vuln,
            severity=severity,
            cwe=cwe,
            source_site=label.site,
            source_kind=label.kind,
            flow=flow,
            hops=hops,
        )
    )


def _apply_import(stmt: ast.Import | ast.ImportFrom, ctx: _Context) -> None:
    """函数内 import 同样更新别名表（作用于当前函数的分析）。"""
    if isinstance(stmt, ast.Import):
        for alias in stmt.names:
            if alias.asname:
                ctx.aliases[alias.asname] = alias.name
            else:
                bind = alias.name.split(".")[0]
                ctx.aliases[bind] = bind
    elif stmt.module and not stmt.level:
        for alias in stmt.names:
            bind = alias.asname or alias.name
            ctx.aliases[bind] = f"{stmt.module}.{alias.name}"


def _exec_stmt(stmt: ast.stmt, state: _State, ctx: _Context) -> None:
    if isinstance(stmt, ast.Assign):
        if len(stmt.targets) == 1:
            _assign_expression(stmt.targets[0], stmt.value, state, ctx, stmt.lineno)
        else:
            # 链式赋值：右侧只求值一次，结构共享给每个目标
            fields, base, union = _evaluate_value(stmt.value, state, ctx, stmt.lineno)
            for target in stmt.targets:
                _assign_value(target, fields, base, union, state, ctx, stmt.lineno)
    elif isinstance(stmt, ast.AugAssign):
        taint = _expr_taint(stmt.value, state, ctx, stmt.lineno)
        target_path = _access_path(stmt.target)
        if target_path is not None:
            current = state.read_path(target_path)
            _assign_target(stmt.target, current | taint, state, ctx, stmt.lineno)
        else:
            # 动态下标：容器级口径下基础变量的既有污点保留
            _assign_target(stmt.target, taint, state, ctx, stmt.lineno)
    elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
        _assign_expression(stmt.target, stmt.value, state, ctx, stmt.lineno)
    elif isinstance(stmt, ast.Expr):
        _expr_taint(stmt.value, state, ctx, stmt.lineno)
    elif isinstance(stmt, ast.Return):
        taint = _expr_taint(stmt.value, state, ctx, stmt.lineno)
        ctx.return_taint |= taint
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
            path = _access_path(target)
            if path is None:
                base = _base_name(target)
                path = base
            if path is not None:
                state.delete_path(path)
    elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
        _apply_import(stmt, ctx)
    # Pass / match / 嵌套定义等：不产生污点事实


def _param_seed_state(
    cfg: FunctionCFG,
    route_params: dict[str, TaintSet] | None = None,
) -> tuple[_State, list[TaintLabel], list[str]]:
    """为位置参数创建符号标签；方法接收者 self/cls 用 receiver 标签单独建模。

    ``route_params``（M13）：路由路径参数名 → 具体 source 标签，与符号标签并集播种。
    """
    state = _State()
    node = cfg.function.node
    labels: list[TaintLabel] = []
    names: list[str] = []
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return state, labels, names
    params = [*node.args.posonlyargs, *node.args.args]
    is_method = "." in cfg.function.qualname
    decorators = getattr(cfg.function, "decorators", ()) or ()
    # @staticmethod 的首参不接收实例/类：名为 self/cls 也应作为普通位置参数
    is_static = any(
        name.rsplit(".", 1)[-1] == "staticmethod" for name in decorators
    )
    for param in params:
        # 方法接收者用独立符号标签建模（M9）：调用点 obj.m() 的接收者污点
        # 经摘要的 receiver_sinks / return_receiver 传播；普通函数里名为
        # self/cls 的参数仍按位置参与摘要，避免参数下标错位
        if param.arg in ("self", "cls") and is_method and not is_static:
            receiver = TaintLabel(
                site=f"{cfg.function.qualname}#self", kind=_RECEIVER_KIND
            )
            state.vars[param.arg] = frozenset({receiver})
            continue
        index = len(labels)
        label = TaintLabel(site=f"{cfg.function.qualname}#arg{index}", kind=f"{_PARAM_PREFIX}{index}")
        labels.append(label)
        names.append(param.arg)
        taint: TaintSet = frozenset({label})
        if route_params and param.arg in route_params:
            taint = taint | route_params[param.arg]
        state.vars[param.arg] = taint
    return state, labels, names


def analyze_function(
    cfg: FunctionCFG,
    *,
    aliases: dict[str, str] | None = None,
    internal: dict[str, list[FunctionCFG]] | None = None,
    summaries: dict[str, FuncSummary] | None = None,
    ruleset: RuleSet | None = None,
    collect: bool = True,
    seen: set | None = None,
    route_params: dict[str, TaintSet] | None = None,
) -> tuple[FuncSummary, list[Finding]]:
    """在函数 CFG 上求不动点，返回 (函数摘要, 污点发现)。"""
    ctx = _Context(
        cfg=cfg,
        file=cfg.function.file or "<unknown>",
        qualname=cfg.function.qualname,
        aliases=dict(aliases or {}),
        internal=internal or {},
        summaries=summaries or {},
        rules=ruleset or default_ruleset(),
        collect=collect,
        seen=seen if seen is not None else set(),
    )

    seed, _param_labels, param_names = _param_seed_state(cfg, route_params)

    outs: dict[int, _State] = {}
    queue: deque[int] = deque([cfg.entry])
    while queue:
        block_id = queue.popleft()
        state = _State()
        if block_id == cfg.entry:
            # 参数符号标签只播种在入口块：每个块都播种会让函数内对参数的
            # 净化（强更新）失效，导致 callee 摘要被污染、调用方出现额外告警
            state.merge(seed)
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

    return_params = set()
    return_concrete = set()
    return_receiver = False
    for label in ctx.return_taint:
        if label.kind.startswith(_PARAM_PREFIX):
            return_params.add(int(label.kind[len(_PARAM_PREFIX):]))
        elif label.kind == _RECEIVER_KIND:
            return_receiver = True
        else:
            return_concrete.add(label)
    summary = FuncSummary(
        return_params=frozenset(return_params),
        return_concrete=frozenset(return_concrete),
        param_sinks={k: tuple(sorted(v, key=lambda s: (s.file, s.line, s.sink))) for k, v in ctx.param_sinks.items()},
        param_names=tuple(param_names),
        receiver_sinks=tuple(
            sorted(ctx.receiver_sinks, key=lambda s: (s.file, s.line, s.sink))
        ),
        return_receiver=return_receiver,
    )
    return summary, ctx.findings


def _route_param_sources(index, cfgs: list[FunctionCFG]) -> dict[int, dict[str, TaintSet]]:
    """按函数收集路由路径参数产生的具体 source 标签（M13）。

    - Flask：路由的 ``view`` 为函数 qualname 且文件一致时匹配；
    - Django：``view`` 字符串按名字末段匹配（不解析 import / include）；
    - 标签 kind 为 ``request.view_args.<name>``，site 取路由定义所在行。
    """
    from pytaint.frontend.parser import route_param_names

    routes = list(getattr(index, "iter_routes", lambda: [])())
    result: dict[int, dict[str, TaintSet]] = {}
    for cfg in cfgs:
        fn = cfg.function
        params: dict[str, TaintSet] = {}
        for route in routes:
            if route.framework == "flask":
                if route.view != fn.qualname or route.file != fn.file:
                    continue
            elif route.view.rsplit(".", 1)[-1] != fn.name:
                continue
            for name in route_param_names(route.path):
                label = TaintLabel(
                    site=f"{route.file}:{route.lineno}",
                    kind=f"request.view_args.{name}",
                )
                params[name] = params.get(name, EMPTY_TAINT) | frozenset({label})
        if params:
            result[id(cfg)] = params
    return result


def analyze_project(
    index,
    cfgs: list[FunctionCFG] | None = None,
    ruleset: RuleSet | None = None,
    interprocedural: bool = True,
) -> list[Finding]:
    """整项目分析：先迭代求摘要不动点，再做一次收集 findings 的最终遍。

    ``interprocedural=False`` 用于消融实验：不建调用索引、不传播摘要，
    项目内调用退化为“接收者 + 实参”的整体合并规则。
    """
    if cfgs is None:
        from pytaint.frontend.cfg import build_cfgs

        cfgs = build_cfgs(index)

    internal = build_internal_index(cfgs) if interprocedural else {}
    route_sources = _route_param_sources(index, cfgs)
    alias_by_file = {
        str(module.path): dict(module.imports)
        for module in index.modules
    }

    summaries: dict[str, FuncSummary] = {}
    if interprocedural:
        max_iterations = max(3, len(cfgs) + 1)
        for _ in range(max_iterations):
            changed = False
            for cfg in cfgs:
                aliases = alias_by_file.get(cfg.function.file, {})
                summary, _ = analyze_function(
                    cfg,
                    aliases=aliases,
                    internal=internal,
                    summaries=summaries,
                    ruleset=ruleset,
                    collect=False,
                    route_params=route_sources.get(id(cfg)),
                )
                if summary != summaries.get(cfg.function.qualname):
                    summaries[cfg.function.qualname] = summary
                    changed = True
            if not changed:
                break

    seen: set = set()
    findings: list[Finding] = []
    for cfg in cfgs:
        aliases = alias_by_file.get(cfg.function.file, {})
        _, function_findings = analyze_function(
            cfg,
            aliases=aliases,
            internal=internal,
            summaries=summaries,
            ruleset=ruleset,
            collect=True,
            seen=seen,
            route_params=route_sources.get(id(cfg)),
        )
        findings.extend(function_findings)
    return findings
