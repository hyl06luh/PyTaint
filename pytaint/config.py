"""项目配置（M8）：``pytaint.toml`` 的加载与校验。

规范位置为 ``[tool.pytaint]``（兼容顶层 ``[pytaint]``）；支持键：

- ``exclude``：glob 列表，排除目录/文件（相对被扫描根目录）；
- ``rules``：YAML 规则文件列表（相对配置文件目录解析）；
- ``baseline``：基线文件（相对配置文件目录解析）；
- ``fail-on``：high / medium / low / none（默认 high）；
- ``min-severity``：low / medium / high（默认 low，报告过滤的下限）。
- ``ignore``：忽略规则表数组（``[[tool.pytaint.ignore]]``：``rule`` 为漏洞类型
  或 ``*``、``path`` 为相对扫描根的 glob、``reason`` 可省略）。

CLI 显式参数优先于配置；``--config FILE`` 指定配置文件，``--no-config`` 关闭自动发现。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from pytaint.report.suppress import IgnoreRule

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10
    import tomli as tomllib

__all__ = [
    "CONFIG_FILENAME",
    "ScanConfig",
    "discover_config",
    "load_config",
]

CONFIG_FILENAME = "pytaint.toml"

_KNOWN_KEYS = {
    "exclude",
    "rules",
    "baseline",
    "fail-on",
    "min-severity",
    "ignore",
}
_FAIL_LEVELS = {"high", "medium", "low", "none"}
_SEVERITIES = {"high", "medium", "low"}


@dataclass
class ScanConfig:
    exclude: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)
    baseline: str | None = None
    fail_on: str = "high"
    min_severity: str = "low"
    ignore: list[IgnoreRule] = field(default_factory=list)
    source: Path | None = None


def discover_config(target: Path) -> Path | None:
    """在目标目录（或单文件所在目录）与当前工作目录查找 ``pytaint.toml``。"""
    candidates: list[Path] = []
    if target.is_dir():
        candidates.append(target / CONFIG_FILENAME)
    else:
        candidates.append(target.parent / CONFIG_FILENAME)
    candidates.append(Path.cwd() / CONFIG_FILENAME)
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _string_list(value, key: str, path: Path) -> list[str]:
    if not isinstance(value, list) or not all(
        isinstance(item, str) and item.strip() for item in value
    ):
        raise ValueError(f"{path}: {key} 必须是字符串列表")
    return [item.strip() for item in value]


def load_config(path: str | Path) -> ScanConfig:
    config_path = Path(path)
    try:
        data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"无法读取配置 {config_path}: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"配置不是合法 TOML {config_path}: {exc}") from exc

    table = None
    tool_table = data.get("tool")
    if isinstance(tool_table, dict):
        table = tool_table.get("pytaint")
    if table is None:
        table = data.get("pytaint")
    if table is None:
        raise ValueError(f"{config_path}: 缺少 [tool.pytaint]（或 [pytaint]）表")
    if not isinstance(table, dict):
        raise ValueError(f"{config_path}: [tool.pytaint] 必须是表")

    unknown = sorted(set(table) - _KNOWN_KEYS)
    if unknown:
        raise ValueError(f"{config_path}: 未知配置项 {unknown}（支持 {sorted(_KNOWN_KEYS)}）")

    base = config_path.resolve().parent
    config = ScanConfig(source=config_path)

    if "exclude" in table:
        config.exclude = _string_list(table["exclude"], "exclude", config_path)
    if "rules" in table:
        config.rules = [
            str((base / item).resolve())
            for item in _string_list(table["rules"], "rules", config_path)
        ]
    if "baseline" in table:
        baseline = table["baseline"]
        if not isinstance(baseline, str) or not baseline.strip():
            raise ValueError(f"{config_path}: baseline 必须是字符串路径")
        config.baseline = str((base / baseline).resolve())
    if "fail-on" in table:
        value = table["fail-on"]
        if value not in _FAIL_LEVELS:
            raise ValueError(f"{config_path}: fail-on 必须是 {sorted(_FAIL_LEVELS)}")
        config.fail_on = value
    if "min-severity" in table:
        value = table["min-severity"]
        if value not in _SEVERITIES:
            raise ValueError(f"{config_path}: min-severity 必须是 {sorted(_SEVERITIES)}")
        config.min_severity = value

    if "ignore" in table:
        raw_rules = table["ignore"]
        if not isinstance(raw_rules, list):
            raise ValueError(
                f"{config_path}: ignore 必须是表数组（[[tool.pytaint.ignore]]）"
            )
        rules: list[IgnoreRule] = []
        for index, item in enumerate(raw_rules):
            if not isinstance(item, dict):
                raise ValueError(f"{config_path}: ignore[{index}] 必须是表")
            unknown_item = set(item) - {"rule", "path", "reason"}
            if unknown_item:
                raise ValueError(
                    f"{config_path}: ignore[{index}] 含未知键 {sorted(unknown_item)}"
                )
            rule = item.get("rule", "*")
            path = item.get("path")
            reason = item.get("reason", "")
            if not isinstance(rule, str) or not rule.strip():
                raise ValueError(f"{config_path}: ignore[{index}].rule 必须是非空字符串")
            if not isinstance(path, str) or not path.strip():
                raise ValueError(f"{config_path}: ignore[{index}].path 必须是非空字符串")
            if not isinstance(reason, str):
                raise ValueError(f"{config_path}: ignore[{index}].reason 必须是字符串")
            rules.append(
                IgnoreRule(
                    rule=rule.strip().upper(),
                    path=path.strip(),
                    reason=reason.strip(),
                )
            )
        config.ignore = rules

    return config
