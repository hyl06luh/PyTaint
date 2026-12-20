# 规则参考

source / sink / sanitizer 由 YAML 声明。默认规则随包分发（`pytaint/data/rules/flask.yaml`、`django.yaml`）；用户可用 `--rules` 追加或覆盖，同名 sink 以用户文件为准。

## 文件格式

```yaml
version: 1
framework: flask        # 仅用于说明，不参与匹配

sources:                # 匹配方式仅支持 attr（属性读取）
  - match: attr
    name: request.args

sinks:                  # 匹配方式仅支持 call（函数/方法调用）
  - match: call
    name: execute       # 不含 . 的模式按调用名末段匹配（任意接收者的 .execute）
    type: SQLI          # 可选：漏洞类型标识（省略时按名字推断）
    severity: high      # 必填：high / medium / low
    cwe: CWE-89         # 必填
    positions: [0]      # 可选：只检查第 0 个位置参数；省略表示全部位置与关键字参数

sanitizers:             # 匹配方式仅支持 call
  - match: call
    name: int
```

## 匹配语义

- 含 `.` 的模式：等于该名字，或以 `.模式` 结尾（`db.cursor.execute` 命中 `cursor.execute`）；
- 不含 `.` 的模式：调用名最后一段相等（`conn.cursor().execute` 命中 `execute`）；
- 无类型信息，同名方法可能误报（如 `ThreadPoolExecutor.execute`），见 `docs/supported.md` 第 7 节。

## 校验规则（加载失败即报错）

- `version` 必须为 1；
- `sink` 必须同时给出 `severity`（high/medium/low）与 `cwe`；
- `name` 不能为空；`positions` 必须是非负整数列表；
- `match` 只能是 `attr`（sources）或 `call`（sinks/sanitizers）。

## 扩展示例

```yaml
version: 1
sinks:
  - match: call
    name: my_framework.raw_sql
    severity: high
    cwe: CWE-89
    positions: [0]
```

```bash
pytaint scan ./app --rules ./my-rules.yaml
```

`--rules` 在默认规则基础上扩展：用户文件只需写增量（或要覆盖的同名 sink），
不需要重复声明默认的 source / sink / sanitizer。

## 查看生效规则（M7）

```bash
pytaint rules                       # 文本列出 sources / sinks / sanitizers
pytaint rules --format json         # 机器可读
pytaint rules --rules ./my-rules.yaml   # 合并自定义规则后的效果
```

默认规则（随包 `flask.yaml` / `django.yaml`）已包含反序列化 sink
（`pickle.loads/load`、`yaml.load/unsafe_load`、`marshal.loads`，DESER / CWE-502）
与 Flask `request.data`。
