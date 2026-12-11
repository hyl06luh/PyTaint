# 规则目录

`source` / `sink` / `sanitizer` 以 YAML 声明，目标是让用户不改代码就能扩充规则。

**M0 状态**：规则文件只是“设计占位”，加载器在 M4 实现，当前扫描不会读取它们。
格式在 M2 首次落地时冻结为 v1，届时本文件与各 YAML 一并更新。

## 约定

- `kind`：`source` | `sink` | `sanitizer`
- `match`：限定匹配方式，M2 支持 `call`（函数调用）与 `attr`（属性访问）
- `name`：完整限定名或后缀匹配，例如 `cursor.execute`
- `severity`：`high` | `medium` | `low`（仅 sink 有效）
- `cwe`：可选，便于生成 SARIF 与报告归类
- `note`：可选，说明该规则的适用边界

## 扩展方式（M4 起）

```bash
pytaint scan ./app --rules ./my-rules.yaml
```

同名规则以用户文件为准；新增 sink 必须同时给出 `severity` 与至少一个 `cwe`，否则加载时报错。
