"""内置 source / sink / sanitizer 规则（M2 硬编码集合）。

M4 将把规则外置为 YAML（设计稿见 rules/*.yaml）；届时本模块改为加载器，
匹配语义保持不变。匹配规则：`dotted` 等于模式，或以 ``.模式`` 结尾
（因此任意变量名的 ``cursor.execute``、``db.cursor.execute`` 都能命中）。
"""

from __future__ import annotations

__all__ = [
    "SOURCE_ATTRS",
    "SINK_TABLE",
    "SANITIZERS",
    "is_source_attr",
    "is_source_call",
    "is_sanitizer_call",
    "sink_info",
]

# Flask 请求对象属性：作为表达式出现即产生污点
SOURCE_ATTRS = (
    "request.args",
    "request.form",
    "request.json",
    "request.cookies",
    "request.headers",
    "request.values",
    "request.files",
)

# sink 表：模式 -> (漏洞类型, 严重级, CWE, 敏感参数位置)
# positions 为 None 表示所有位置参数 + 关键字参数都敏感；
# 否则只检查列出的位置参数下标（例如 execute 只看 SQL 字符串本身）。
#
# 匹配语义（M2）：
# - 含 ``.`` 的模式按限定名匹配（等于或以 ``.模式`` 结尾），
#   如 ``os.system``、``subprocess.run``；
# - 不含 ``.`` 的模式按“调用名的最后一段”匹配，
#   如任意接收者的 ``.execute(...)`` / ``.open(...)``（无类型信息下的
#   保守选择，ThreadPoolExecutor.execute 这类同名方法可能误报，已声明）。
# 已知限制：``from os import system`` 的别名调用不解析（M2 不追踪 import）。
SINK_TABLE: dict[str, tuple[str, str, str, tuple[int, ...] | None]] = {
    "execute": ("SQLI", "high", "CWE-89", (0,)),
    "executemany": ("SQLI", "high", "CWE-89", (0,)),
    "os.system": ("CMDI", "high", "CWE-78", None),
    "os.popen": ("CMDI", "high", "CWE-78", None),
    "subprocess.run": ("CMDI", "high", "CWE-78", None),
    "subprocess.call": ("CMDI", "high", "CWE-78", None),
    "subprocess.check_output": ("CMDI", "high", "CWE-78", None),
    "subprocess.Popen": ("CMDI", "high", "CWE-78", None),
    "eval": ("CODE", "high", "CWE-95", None),
    "exec": ("CODE", "high", "CWE-95", None),
    "open": ("PATH", "medium", "CWE-22", (0,)),
    "render_template_string": ("XSS", "high", "CWE-1336", (0,)),
}

# 净化函数：返回值视为干净（格上的强更新 / kill）
SANITIZERS = (
    "escape",
    "markupsafe.escape",
    "int",
    "float",
    "shlex.quote",
    "os.path.basename",
    "secure_filename",
    "werkzeug.utils.secure_filename",
)


def _matches(dotted: str, pattern: str) -> bool:
    return dotted == pattern or dotted.endswith("." + pattern)


def _matches_sink(dotted: str, pattern: str) -> bool:
    if "." in pattern:
        return _matches(dotted, pattern)
    leaf = dotted.rsplit(".", 1)[-1]
    return leaf == pattern


def is_source_attr(dotted: str) -> bool:
    return any(_matches(dotted, pattern) for pattern in SOURCE_ATTRS)


def is_source_call(dotted: str) -> bool:
    """`request.args.get` 这类“source 容器上的方法调用”。"""
    if "." not in dotted:
        return False
    return is_source_attr(dotted.rsplit(".", 1)[0])


def is_sanitizer_call(dotted: str) -> bool:
    return any(_matches(dotted, pattern) for pattern in SANITIZERS)


def sink_info(dotted: str) -> tuple[str, str, str, str, tuple[int, ...] | None] | None:
    """返回 (命中模式, 漏洞类型, 严重级, CWE, 敏感参数位置)。"""
    for pattern, (vuln, severity, cwe, positions) in SINK_TABLE.items():
        if _matches_sink(dotted, pattern):
            return pattern, vuln, severity, cwe, positions
    return None
