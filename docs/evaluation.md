# 评测方法与结果（M5）

## 1. 数据集

`benchmarks/cases/` 共 40 个用例，每个用例是独立目录（`app.py` + `expected.jsonl`），由 `benchmarks/generate_cases.py` 确定性生成：标注行号取“标记所在行”，避免手写行号漂移。用例按“漏洞类型 × 传播形态”正交设计。

| 类型 | 正例数 | 覆盖形态 |
| --- | --- | --- |
| SQLI | 11 | f-string、拼接、`%`、`.format`、循环累积、容器字段、list 下标、跨函数参数、跨函数返回值、kwargs、`executemany` |
| CMDI | 9 | `os.system`、`os.popen`、`subprocess.run`（字符串/列表）、`check_output`、跨函数、kwargs、import 别名、返回值入 sink |
| PATH | 3 | `open(join(...))`、字符串拼接、跨函数参数（含 `open(...).read()` 链式方法） |
| XSS | 3 | `render_template_string` 拼接、Django `mark_safe`、跨函数返回值 |
| CODE | 2 | `eval`、`exec` 拼接 |

负例 12 个：参数化查询、`int`/`escape`/`shlex.quote`/`basename` 净化、常量参数、污点未达 sink、callee 内净化、强更新覆盖、非 sink 调用、干净函数、Django 干净视图。
合计正例 28、负例 12。

## 2. 指标与口径

- **finding 级**：以 (文件, 行, 类型) 匹配标注；未匹配的发现计 FP，未命中的正例计 FN；
- **case 级**（仅基线对比用）：用例内是否报告任意问题，与“该用例是否含正例”比较；
- 单次评测耗时取 wall-clock（本机 Windows、Python 3.10）。

复现：

```bash
python benchmarks/generate_cases.py        # 重新生成用例（确定性）
python benchmarks/evaluate.py --ablation --baselines
```

结果写入 `benchmarks/results/summary.{json,md}`。

## 3. 结果

### 3.1 总体（finding 级）

| TP | FP | FN | Precision | Recall | F1 | 耗时 |
| --- | --- | --- | --- | --- | --- | --- |
| 28 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.06 s |

### 3.2 消融实验

| 配置 | TP | FP | FN | Precision | Recall |
| --- | --- | --- | --- | --- | --- |
| full | 28 | 0 | 0 | 1.000 | 1.000 |
| no-sanitizer | 28 | 5 | 0 | 0.849 | 1.000 |
| no-interprocedural | 20 | 0 | 8 | 1.000 | 0.714 |

解读：去掉净化规则后 5 个负例变成误报（`int/escape/shlex.quote/basename` 与 callee 内净化），正例召回不变——净化规则只影响误报；去掉过程间摘要后 8 个跨函数正例漏报（含返回值传播与参数直达 sink），说明 M3 的摘要对召回有实质贡献。

### 3.3 基线对比（case 级）

| 工具 | 可用 | Precision | Recall | 备注 |
| --- | --- | --- | --- | --- |
| PyTaint | 是 | 1.000 | 1.000 | finding 级；本表 case 级同为 1.0 |
| Bandit 1.9.4 | 是 | 0.778 | 0.750 | 21 TP / 6 FP / 7 FN |
| Semgrep | 否 | - | - | 本机未安装；适配器已实现，安装后自动纳入 |

Bandit 的误报主要来自“模式匹配不区分污点是否可达”（如 `os.system` 常量、`subprocess` 导入），漏报集中在跨函数与拼接场景；PyTaint 的差异来自数据流追踪与 sanitizer 建模。

## 4. 有效性威胁（Threats to validity）

- **数据集自建**：40 个用例由本项目设计，规则与用例同源，存在“贴着实现写样例”的风险；已用负例（12/40）与消融实验缓解，但仍不能替代真实项目评测。
- **基线口径**：Bandit 是模式匹配工具，按 case 级“是否报告”比较对其相对有利（只要报一次就算检出）；Semgrep/Pysa 未参与，横向结论有限。
- **规模**：单文件、函数级用例为主，未覆盖大型项目、模板与 ORM 内部传播；真实项目的召回预计低于本数据集。
- **环境**：耗时数据来自单机单次运行，未做统计显著性检验。

## 5. 结论

在自建评测集上，PyTaint 达到 finding 级 1.00/1.00；消融实验量化了净化规则与过程间摘要各自的作用；与 Bandit 的对比显示“污点可达性 + 净化建模”在本数据集上带来明显收益。上述结论的适用范围受第 4 节威胁限制。
