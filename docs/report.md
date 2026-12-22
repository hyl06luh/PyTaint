# PyTaint 项目报告

> 题目：PyTaint —— 面向 Python Web（Flask / Django）的静态污点分析器
> 版本：0.9.0（2026-12-22）
> 仓库：<https://github.com/hyl06luh/PyTaint>

## 1. 问题与目标

Web 应用中的 SQL 注入、命令注入、路径穿越、模板注入等漏洞，本质上是“不可信的 HTTP 请求输入（source）未经净化到达危险操作（sink）”。PyTaint 的目标是在**不运行目标程序**的前提下：

1. 解析 Flask / Django 项目源码，建立函数索引与函数内控制流图（CFG）；
2. 在 CFG 上做前向 may 污点数据流分析，求不动点；
3. 通过函数摘要做过程间传播，覆盖参数、返回值、方法接收者（`self`）等跨函数流；
4. 用 YAML 规则声明 source / sink / sanitizer，支持用户扩展；
5. 输出带源码行号、传播路径（hop 链）的 text / json / sarif / html 报告，可接入 CI 门禁；
6. 在 40 个标注用例与真实靶场上给出可复现的 precision / recall / 耗时数据。

非目标（详见 `README.md` 与 `docs/supported.md`）：不实现完整 Python 解释器，不处理 `eval` 动态生成代码、元类魔法、跨语言分析，不追求 soundness 完备，而是以文档化的误报/漏报边界替代“声称支持一切”。

## 2. 系统架构

```text
源码目录
  → frontend/parser.py   ast 解析 + 模块/函数/类/路由索引（Flask 装饰器、Django urlpatterns、import 别名）
  → frontend/cfg.py      函数级 CFG（语句级基本块 + 九类边语义 + 不可达标记）
  → analysis/intra.py    前向 may 污点数据流（worklist 不动点）+ 过程间摘要 + hop 链
  → analysis/summary.py  函数摘要（return_params / return_concrete / param_sinks / receiver_sinks / return_receiver）
  → models/rules.py      YAML 规则加载与校验（source / sink / sanitizer，match: attr | call）
  → report/              render（text/json）、sarif、html、suppress（内联忽略 / 基线 / 规则级忽略）
  → cli.py               scan / cfg / rules 子命令、pytaint.toml 配置、退出码门禁
```

关键数据流分析设计（与经典数据流框架对应）：

- **抽象域与格**：`TaintLabel(site, kind)` 记录 source 位置与类别；每个存储位置映射到标签集合，序关系为子集包含，`⊔` 为集合并；这是数据流分析框架中“抽象域 + ⊔ + 传递函数”的直接落地。
- **过程内求解**：以语句级 CFG 为骨架，worklist 从入口块迭代到 `vars` 不再变化；赋值是强更新（净化 kill），其余调用保守地把“接收者 + 实参”污点传给返回值。
- **过程间分析**：整项目迭代求函数摘要不动点；`param#i` / `receiver` 符号标签表达参数与接收者；调用点按摘要组合出跨函数发现，归位到 callee 内的 sink 行；两跳以上链路通过 `param_sinks` / `receiver_sinks` 继承收敛。
- **字段敏感（M11）**：状态键扩展为访问路径（`x`、`x.a`、`x["k"]`、`x[0]`）；读取 = 自身 ∪ 后代 ∪ 祖先直接污点；写入 = 清除后代后强更新；动态下标退回容器级近似。
- **容器字面量与解包（M12）**：常量键 dict / 无 `*` 的 list、tuple 按字段路径落位；等长解包先求值右侧再逐元素写入（`a, b = b, a` 正确）；`*` 解包与非恒定键退回整体。
- **Web 入口覆盖（M13）**：`request.get_json()/get_data()` 等 `match: call` source；`request.url/path/full_path/query_string` 等属性；Flask/Django 路由路径参数（非 `int/float/uuid/any` 转换器）以 `request.view_args.<name>` 播种。

## 3. 实现要点与迭代过程

项目按里程碑迭代，每个里程碑都有 CHANGELOG、devlog 决策记录与测试数据（详见 `docs/devlog.md`）：

| 里程碑 | 版本 | 内容 |
| --- | --- | --- |
| M0–M6 | 0.1.0 | 骨架、CFG、过程内污点、过程间摘要、规则/Django/SARIF、40 用例评测、发布 |
| 复检 | 0.1.1 | BOM/GBK 源码、hop 上限、`cfg --out` 错误路径修复 |
| M7/M8 | 0.2.0 / 0.3.0 | 抑制与基线、`--fail-on`、HTML、`pytaint rules`；`pytaint.toml` 配置、`--exclude`、`--min-severity` |
| M9/M10 | 0.4.0 / 0.5.0 | 方法接收者（`self`）污点摘要；全量复检 + 规则级忽略（类型 × 路径 glob） |
| M11 | 0.6.0 | 字段敏感访问路径（属性 / 常量下标 / 负下标回退 / 路径级强更新） |
| M12 | 0.7.0 | 容器字面量结构与解包赋值精度（先求值后写目标） |
| M13 | 0.8.0 | 真实项目泛化验证 + Web 入口覆盖扩展（call source、请求属性、路由参数） |
| M14 | 0.9.0 | 局限修复：同名调用作用域解析、星号解包、基线模糊匹配、安全内置调用 |

工程化：138→153 个 pytest 用例（另 45 个 subtests）、`pyflakes` 0 告警、GitHub Actions（Python 3.10/3.11/3.12 测试 + 示例冒烟 + SARIF 校验 + 评测门禁）、MIT LICENSE、公开仓库与 `v0.1.0`–`v0.9.0` release tags。

## 4. 评测结果

### 4.1 自建 40 用例（finding 级）

| TP | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- |
| 28 | 0 | 0 | 1.000 | 1.000 | 1.000 |

消融实验：去掉 sanitizer 后 5 个负例误报（P=0.849，R=1.000）；去掉过程间摘要后 8 个跨函数正例漏报（P=1.000，R=0.714）。说明净化规则主要压误报、过程间摘要主要提召回。

### 4.2 基线对比（case 级）

| 工具 | 可用 | Precision | Recall | 备注 |
| --- | --- | --- | --- | --- |
| PyTaint | 是 | 1.000 | 1.000 | finding 级；case 级同为 1.0 |
| Bandit 1.9.4 | 是 | 0.778 | 0.750 | 21 TP / 6 FP / 7 FN |
| Semgrep 1.190.0 | 是 | 0.818 | 0.321 | 9 TP / 2 FP / 19 FN；`p/security-audit` 规则包 |

### 4.3 真实项目泛化验证（M13）

| 项目 | 文件/函数/路由 | 发现 | 说明 |
| --- | --- | --- | --- |
| `we45/Vulnerable-Flask-App` | 3 / 19 / 11 | 2 | SQLI（`db.engine.execute`）+ XSS（`render_template_string`） |
| `fportantier/vulpy` `bad/` | 18 / 41 / 16 | 7 | 全为 `libuser.py` SQLI |
| `fportantier/vulpy` `good/` | 17 / 45 / 19 | 0 | 修复版零误报 |
| `JasonHinds13/hackable` | 1 / 10 / 6 | 2 | SQLI（`request.json`、路由参数 `<item>`） |
| `lokori/flask-vuln` | 0 / 0 / 0 | 0 | Python 2 语法 → 解析错误，不中断 |

详见 `docs/evaluation.md` 第 6 节。

## 5. 已知局限

- 过程间为上下文不敏感摘要（0-CFA 风格）；调用默认按名字末段解析（`self/cls.method()` 优先当前类、裸名调用优先同文件，其它同名候选仍合并摘要）。
- 任意（非项目内）调用返回值仍保守携带实参污点（`len`/`bool`/`isinstance` 等安全内置调用除外）；sink 按方法名末段匹配可能误报。
- 动态下标、非恒定键、`**` 展开退回容器级近似；星号解包在字面量序列上逐元素、否则退回整体；变量别名不追踪；跨函数返回/传参不保留字段粒度。
- 路由参数覆盖 Flask 装饰器路由与 Django 字面量 `urlpatterns`，不解析 `include()`；`int/float/uuid/any` 转换器不播种。
- 无路径可行性判定（SMT）；不做上下文敏感。
- 基线优先按 (文件, 行, 类型, sink, source_kind) 精确匹配，行号变化后退回忽略行号的模糊键 (文件, 类型, sink, source_kind) 匹配。

## 6. 使用与复现

### 6.1 安装

```bash
python -m pip install -e .
```

### 6.2 基本使用：扫描并查看报告

```bash
pytaint scan examples/vuln_flask                 # 文本报告，含 source → sink 的 hop 链
pytaint scan examples/vuln_flask --format json    # 机器可读 JSON
pytaint scan examples/vuln_flask --format sarif --exit-zero > pytaint.sarif   # GitHub Code Scanning
pytaint scan examples/vuln_flask --format html --exit-zero > report.html      # 单文件 HTML
```

### 6.3 查看 CFG 与规则

```bash
pytaint cfg examples/vuln_flask --function ping
pytaint cfg examples/vuln_flask --dot --out cfg.dot
pytaint rules                                      # 当前 source / sink / sanitizer
pytaint rules --format json
pytaint scan ./app --rules ./my-rules.yaml         # 在默认规则上追加/覆盖
```

### 6.4 过滤与 CI 门禁

```bash
pytaint scan ./project --exclude "tests/*" --exclude venv
pytaint scan ./project --min-severity high
pytaint scan ./project --fail-on medium            # 达到阈值返回 1
pytaint scan ./project --write-baseline pytaint-baseline.json
pytaint scan ./project --baseline pytaint-baseline.json
pytaint scan ./project --ignore "SQLI:legacy/*" --ignore "*:tests/*"
```

项目配置 `pytaint.toml`（也可 `--config` 指定、`--no-config` 关闭）：

```toml
[tool.pytaint]
exclude = ["tests/*"]
fail-on = "medium"
baseline = "pytaint-baseline.json"
```

### 6.5 复现测试与评测

```bash
python -m pip install -e ".[dev]"
python -m pytest -o addopts= -q
pytaint scan examples/vuln_flask
python benchmarks/evaluate.py --ablation --baselines
```

更多文档：`docs/design.md`（算法设计）、`docs/supported.md`（支持矩阵与近似口径）、`docs/evaluation.md`（评测方法与数据）、`docs/devlog.md`（里程碑决策记录）、`docs/rules.md`（规则 YAML 参考）、`docs/configuration.md`（`pytaint.toml`）。
