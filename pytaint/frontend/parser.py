from __future__ import annotations

"""AST 索引层。

M0 做语法级索引：收集模块、函数、类与 Flask 风格路由。
CFG 构建（`frontend/cfg.py`）在此索引之上进行。
"""

import ast
import fnmatch
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
}

# Flask 2.x 支持 @app.get/@app.post 等快捷装饰器
ROUTE_METHODS = {"route", "get", "post", "put", "delete", "patch"}

# Django 路由：urlpatterns 中的 path()/re_path()/url() 调用
DJANGO_ROUTE_FUNCS = {"path", "re_path", "url"}


@dataclass(frozen=True)
class FunctionInfo:
    name: str
    qualname: str
    lineno: int
    decorators: tuple[str, ...] = ()
    file: str = ""
    # 保留函数节点的 AST 引用，供 M1 的 CFG 构建使用
    node: ast.AST | None = None


@dataclass(frozen=True)
class RouteInfo:
    path: str
    view: str
    lineno: int
    file: str
    framework: str = "flask"


@dataclass
class ModuleInfo:
    path: Path
    functions: list[FunctionInfo] = field(default_factory=list)
    classes: list[str] = field(default_factory=list)
    routes: list[RouteInfo] = field(default_factory=list)
    # 模块级 import 绑定：别名 -> 完整点分名（供 M3 过程间分析解析调用）
    imports: dict[str, str] = field(default_factory=dict)


@dataclass
class ProjectIndex:
    root: Path
    modules: list[ModuleInfo] = field(default_factory=list)
    errors: list[tuple[Path, str]] = field(default_factory=list)

    @property
    def file_count(self) -> int:
        return len(self.modules)

    @property
    def function_count(self) -> int:
        return sum(len(m.functions) for m in self.modules)

    @property
    def class_count(self) -> int:
        return sum(len(m.classes) for m in self.modules)

    @property
    def route_count(self) -> int:
        return sum(len(m.routes) for m in self.modules)

    def iter_routes(self):
        for module in self.modules:
            yield from module.routes

    def iter_functions(self):
        for module in self.modules:
            yield from module.functions


def _decorator_name(node: ast.expr) -> str:
    target = node.func if isinstance(node, ast.Call) else node
    try:
        return ast.unparse(target)
    except Exception:  # 极少数无法反解析的节点，退化为空串
        return ""


def _route_path(node: ast.expr) -> str:
    if isinstance(node, ast.Call) and node.args:
        first = node.args[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            return first.value
    return "<dynamic>"


_ROUTE_PARAM_RE = re.compile(
    r"<(?:(?P<converter>[A-Za-z_][A-Za-z0-9_]*)(?:\([^)]*\))?:)?"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)>"
)
_DJANGO_NAMED_GROUP_RE = re.compile(r"\(\?P<(?P<name>[A-Za-z_][A-Za-z0-9_]*)>")
# 这些转换器把取值范围约束为数字/ UUID/ 固定候选，不视为不可信字符串
_SAFE_ROUTE_CONVERTERS = {"int", "float", "uuid", "any"}


def route_param_names(path: str) -> tuple[str, ...]:
    """提取路由路径中的参数名（M13）。

    - Flask / Django 风格 ``<name>``、``<int:name>``、``<any(a,b):name>``；
    - Django ``re_path`` 命名组 ``(?P<name>...)``；
    - ``<dynamic>`` 占位（路径无法静态取字面量）不算参数；
    - 受 ``int`` / ``float`` / ``uuid`` / ``any`` 转换器约束的参数视为非字符串污点源。
    """
    if not path or path == "<dynamic>":
        return ()
    names: list[str] = []
    for match in _ROUTE_PARAM_RE.finditer(path):
        converter = match.group("converter")
        if converter and converter.lower() in _SAFE_ROUTE_CONVERTERS:
            continue
        names.append(match.group("name"))
    for match in _DJANGO_NAMED_GROUP_RE.finditer(path):
        names.append(match.group("name"))
    return tuple(dict.fromkeys(names))


def _route_framework(decorator: str) -> str:
    lowered = decorator.lower()
    if "django" in lowered:
        return "django"
    return "flask"


def _function_info(node: ast.AST, qualname: str, file: str = "") -> FunctionInfo:
    decorators = tuple(_decorator_name(d) for d in getattr(node, "decorator_list", []))
    return FunctionInfo(
        name=getattr(node, "name", qualname),
        qualname=qualname,
        lineno=getattr(node, "lineno", 0),
        decorators=decorators,
        file=file,
        node=node,
    )


def _collect_routes(node: ast.AST, qualname: str, module: ModuleInfo) -> None:
    for _, dec in enumerate(getattr(node, "decorator_list", [])):
        name = _decorator_name(dec)
        leaf = name.rsplit(".", 1)[-1]
        if leaf not in ROUTE_METHODS:
            continue
        module.routes.append(
            RouteInfo(
                path=_route_path(dec),
                view=qualname,
                lineno=getattr(node, "lineno", 0),
                file=str(module.path),
                framework=_route_framework(name),
            )
        )


def _collect_imports(tree: ast.Module, module: ModuleInfo) -> None:
    """收集模块级 import 绑定（相对导入不解析）。"""
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    module.imports[alias.asname] = alias.name
                else:
                    bind = alias.name.split(".")[0]
                    module.imports[bind] = bind
        elif isinstance(node, ast.ImportFrom):
            if node.module is None or node.level:
                continue  # 相对导入不解析
            for alias in node.names:
                bind = alias.asname or alias.name
                module.imports[bind] = f"{node.module}.{alias.name}"


def _index_module(tree: ast.Module, module: ModuleInfo) -> None:
    _collect_imports(tree, module)
    _collect_django_routes(tree, module)
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            module.functions.append(_function_info(node, node.name, str(module.path)))
            _collect_routes(node, node.name, module)
        elif isinstance(node, ast.ClassDef):
            module.classes.append(node.name)
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    qualname = f"{node.name}.{item.name}"
                    module.functions.append(
                        _function_info(item, qualname, str(module.path))
                    )
                    _collect_routes(item, qualname, module)


def _collect_django_routes(tree: ast.Module, module: ModuleInfo) -> None:
    """解析模块级 ``urlpatterns = [path("x/", view), ...]``。"""
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        targets = [target.id for target in node.targets if isinstance(target, ast.Name)]
        if "urlpatterns" not in targets:
            continue
        if not isinstance(node.value, (ast.List, ast.Tuple)):
            continue
        for element in node.value.elts:
            if not isinstance(element, ast.Call):
                continue
            func = element.func
            if isinstance(func, ast.Name):
                name = func.id
            elif isinstance(func, ast.Attribute):
                name = func.attr
            else:
                continue
            if name not in DJANGO_ROUTE_FUNCS:
                continue
            view = "<unknown>"
            if len(element.args) >= 2:
                try:
                    view = ast.unparse(element.args[1])
                except Exception:
                    view = "<unknown>"
            module.routes.append(
                RouteInfo(
                    path=_route_path(element),
                    view=view,
                    lineno=getattr(element, "lineno", 0),
                    file=str(module.path),
                    framework="django",
                )
            )


def _is_excluded(rel_posix: str, patterns: list[str]) -> bool:
    """相对路径是否命中排除模式（fnmatch；无斜杠的模式按任一路径段匹配）。"""
    for pattern in patterns:
        if fnmatch.fnmatch(rel_posix, pattern):
            return True
        if "/" not in pattern and pattern in rel_posix.split("/"):
            return True
    return False


def scan_path(root: Path | str, exclude: list[str] | None = None) -> ProjectIndex:
    """扫描目录（或单个 .py 文件），返回项目索引。

    语法错误不会中断扫描，而是记录在 ``ProjectIndex.errors`` 中。
    """
    root_path = Path(root)
    if not root_path.exists():
        raise FileNotFoundError(str(root_path))
    root_path = root_path.resolve()

    index = ProjectIndex(root=root_path)
    patterns = [
        pattern.strip().strip("/")
        for pattern in (exclude or [])
        if pattern and pattern.strip()
    ]
    if root_path.is_file():
        if root_path.suffix != ".py":
            return index
        py_files = [root_path]
    else:
        py_files = []
        for dirpath, dirnames, filenames in os.walk(root_path):
            current = Path(dirpath)
            kept_dirs = []
            for dirname in dirnames:
                if dirname in SKIP_DIRS or dirname.startswith("."):
                    continue
                rel_dir = (current / dirname).relative_to(root_path).as_posix()
                if patterns and _is_excluded(rel_dir, patterns):
                    continue
                kept_dirs.append(dirname)
            dirnames[:] = sorted(kept_dirs)
            for filename in sorted(filenames):
                if filename.endswith(".py"):
                    candidate = Path(dirpath) / filename
                    if patterns:
                        rel_file = candidate.relative_to(root_path).as_posix()
                        if _is_excluded(rel_file, patterns):
                            continue
                    py_files.append(candidate)

    for path in py_files:
        try:
            source = _read_source(path)
            tree = ast.parse(source, filename=str(path))
        except (SyntaxError, UnicodeDecodeError, OSError) as exc:
            index.errors.append((path, str(exc)))
            continue

        rel = path.name if root_path.is_file() else str(path.relative_to(root_path))
        module = ModuleInfo(path=Path(rel))
        _index_module(tree, module)
        index.modules.append(module)

    return index


def _read_source(path: Path) -> str:
    """读取源码：容忍 UTF-8 BOM，并回退到 GBK（中文 Windows 旧文件）。

    两种编码都失败时抛出 ``UnicodeDecodeError``，由调用方记录为解析错误。
    """
    raw = path.read_bytes()
    for encoding in ("utf-8-sig", "gbk"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    raise UnicodeDecodeError("utf-8-sig", raw, 0, len(raw), "无法解码源码")
