# 评测方法与结果（M5–M13）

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
| Semgrep 1.190.0 | 是 | 0.818 | 0.321 | 9 TP / 2 FP / 19 FN；`--config p/security-audit`（M13 安装后纳入） |

Bandit 的误报主要来自“模式匹配不区分污点是否可达”（如 `os.system` 常量、`subprocess` 导入），漏报集中在跨函数与拼接场景；Semgrep 默认 `p/security-audit` 规则集偏模式匹配，召回仅 0.321（跨函数/拼接/容器流多数漏报），2 个误报来自弱 sanitizer 建模；PyTaint 的差异来自数据流追踪、过程间摘要与 sanitizer 建模。

## 4. 有效性威胁（Threats to validity）

- **数据集自建**：40 个用例由本项目设计，规则与用例同源，存在“贴着实现写样例”的风险；已用负例（12/40）与消融实验缓解，并在第 6 节补充了 4 个公开真实靶场的泛化验证（未参与调参）。
- **基线口径**：Bandit 是模式匹配工具，按 case 级“是否报告”比较对其相对有利（只要报一次就算检出）；Semgrep/Pysa 未参与，横向结论有限。
- **规模**：单文件、函数级用例为主，未覆盖大型项目、模板与 ORM 内部传播；真实项目的召回预计低于本数据集。
- **环境**：耗时数据来自单机单次运行，未做统计显著性检验。

## 5. 结论

在自建评测集上，PyTaint 达到 finding 级 1.00/1.00；消融实验量化了净化规则与过程间摘要各自的作用；与 Bandit 的对比显示“污点可达性 + 净化建模”在本数据集上带来明显收益。上述结论的适用范围受第 4 节威胁限制。

## 6. 真实项目泛化验证（M13）

为缓解“自建集同源”风险，在 4 个公开小型 Flask 靶场（另附 1 个 Python 2 样本）上运行 `pytaint scan <dir> --format json --exit-zero`；人工阅读源码确认命中位置对应真实漏洞。靶场只用于泛化验证，不参与调参，也不计入上表 40 用例指标。

| 项目（版本） | 文件/函数/路由 | 发现 | 结果 |
| --- | --- | --- | --- |
| `we45/Vulnerable-Flask-App`（master） | 3 / 19 / 11 | 2 | SQLI `app.py:265`（`db.engine.execute`，`request.json → %` 拼接）；XSS `app.py:114`（`render_template_string`，`request.url → %` 模板） |
| `fportantier/vulpy` `bad/` | 18 / 41 / 16 | 7 | 全部 SQLI：`libuser.py:12/25/53`；来源 `request.form.get`（6）与 `request.get_json → keygen → login`（1） |
| `fportantier/vulpy` `good/` | 17 / 45 / 19 | 0 | 修复版无任何告警（误报对照） |
| `JasonHinds13/hackable`（master） | 1 / 10 / 6 | 2 | SQLI `main.py:25`（`request.json`）；SQLI `main.py:56`（路由参数 `<item>`） |
| `lokori/flask-vuln`（master） | 0 / 0 / 0 | 0 | Python 2 语法，记为 1 条解析错误，不中断扫描 |

扫描耗时：单项目 0.2–0.5 s（本机 Windows、Python 3.10）。泛化验证驱动的覆盖修复（M13）：`request.get_json()/get_data()` 方法调用 source、`request.url` 等请求属性、Flask/Django 路由路径参数 source（详见 `CHANGELOG.md` 0.8.0 与 `docs/devlog.md` M13）。

局限：样本规模小、以故意漏洞靶场为主；未在大型生产代码库上测量告警密度与耗时；Python 2 代码不支持。
