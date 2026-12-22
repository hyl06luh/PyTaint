# 项目配置（`pytaint.toml`）

M8 起 `scan` / `cfg` 支持项目级配置，避免每次在命令行重复参数。

## 发现顺序

1. 被扫描目录下的 `pytaint.toml`（单文件扫描时为其所在目录）；
2. 当前工作目录下的 `pytaint.toml`；
3. 以上都没有则不加载配置。

用 `--config FILE` 显式指定；`--no-config` 关闭自动发现（`--config` 与 `--no-config` 不能同时使用）。
`pytaint rules` 不使用配置文件（规则文件用 `--rules` 显式指定）。

## 示例

```toml
[tool.pytaint]
exclude = ["tests/*", "venv", "*/migrations/*"]
rules = ["rules/company.yaml"]
baseline = "pytaint-baseline.json"
fail-on = "medium"
min-severity = "low"

[[tool.pytaint.ignore]]
rule = "SQLI"            # 漏洞类型（大写；"*" 表示全部）
path = "legacy/*"        # 相对扫描根目录的 glob
reason = "历史代码，已确认安全"   # 可省略
```

顶层 `[pytaint]` 表同样被接受（与 `[tool.pytaint]` 等价）。

## 字段

| 键 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `exclude` | string 列表 | `[]` | glob 排除模式（相对扫描根目录；不含 `/` 的模式按任一路径段匹配，如 `venv`、`tests`） |
| `rules` | string 列表 | `[]` | 追加/覆盖的规则 YAML（相对配置文件目录解析） |
| `baseline` | string | 无 | 基线文件路径（相对配置文件目录解析） |
| `fail-on` | `high`/`medium`/`low`/`none` | `high` | 退出码阈值 |
| `min-severity` | `low`/`medium`/`high` | `low` | 报告过滤下限（低于该级别的发现不输出、不计入退出码与基线写入） |
| `ignore` | 表数组 | `[]` | 规则级忽略：`rule`（漏洞类型或 `*`）+ `path`（相对扫描根 glob）+ 可省略 `reason` |

## 优先级与处理顺序

- CLI 显式参数优先于配置：出现 `--exclude` / `--rules` / `--baseline` / `--fail-on` / `--min-severity` 时**替换**同名配置值；
- `--exit-zero` 始终等价于 `fail-on = none`；
- 处理顺序：索引（按 `exclude` 过滤）→ 分析 → 内联忽略 → 基线抑制 → 规则级忽略（`ignore` / `--ignore`）→ `min-severity` 过滤 → 渲染 / `--write-baseline` / 退出码；
- `--ignore RULE:PATTERN`（可重复，如 `SQLI:legacy/*`、`*:tests/*`）出现时**替换**配置中的 `ignore`；
- 忽略规则与 `exclude` 的 glob 语义一致：`fnmatch`，无 `/` 的模式按路径段匹配；被忽略的发现计入“已抑制”计数；
- 校验严格：未知键、非法枚举值、类型错误都会以退出码 2 报错并提示具体位置。
