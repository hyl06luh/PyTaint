# 基准样例集

M5 的评测数据。当前只有目录结构与标注格式，样例从 M0 起逐步补充（先写样例，再写规则，避免规则贴着自己的实现走）。

## 目录约定

```text
benchmarks/
├── cases/
│   ├── sqli_fstring/
│   │   ├── app.py
│   │   └── expected.jsonl
│   └── xss_concat/
│       ├── app.py
│       └── expected.jsonl
└── README.md
```

每个 case 是一个可独立扫描的目录，`expected.jsonl` 与该目录内文件一一对应。

## expected.jsonl 字段

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `file` | string | 相对于 case 目录的文件路径 |
| `line` | int | sink 所在行号 |
| `type` | string | `SQLI` / `CMDI` / `PATH` / `XSS` / `CODE` / `DESER` |
| `sink` | string | 命中的 sink 名称，如 `cursor.execute` |
| `should_report` | bool | `true` 为正例；`false` 为负例（净化后不应报告） |
| `source` | string | source 描述（可省略），如 `request.args.get` |
| `note` | string | 标注理由（可省略） |

示例：

```json
{"file": "app.py", "line": 21, "type": "SQLI", "sink": "cursor.execute", "should_report": true, "source": "request.args"}
{"file": "app.py", "line": 40, "type": "SQLI", "sink": "cursor.execute", "should_report": false, "note": "参数化查询"}
```

## 设计原则

- 按“漏洞类型 × 传播形态”正交取样：直接、拼接、跨函数、经容器、经字段、被净化。
- 每个正例尽量配一个结构相似的负例，用于暴露误报。
- 样例代码只依赖标准库，保证 CI 不需要安装 Flask/Django 即可扫描。

## 生成与评测（M5）

```bash
python benchmarks/generate_cases.py          # 确定性生成 40 个用例
python benchmarks/evaluate.py --ablation --baselines
```

- 用例由 `generate_cases.py` 中的声明式清单生成（28 正例 + 12 负例），
  标注行号由标记自动计算；
- `evaluate.py` 输出 finding 级 precision/recall/F1、按类型细分、消融
  （no-sanitizer / no-interprocedural）与基线对比（Bandit/Semgrep，未安装则标记）；
- 结果写入 `benchmarks/results/summary.json` 与 `summary.md`；
  方法与结论见 `docs/evaluation.md`。
