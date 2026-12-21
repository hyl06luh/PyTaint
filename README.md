# PyTaint

PyTaint 是一个面向 Python Web 应用（Flask / Django）的静态污点分析器：不运行程序，追踪 HTTP 请求输入在代码中的传播，报告其到达危险操作的路径。

> 课程背景：本项目为《软件分析技术》课程 Lab 自选题目，目标是交付一个具有实用价值的程序分析工具。

## 当前状态

**当前版本 0.8.0**：`pytaint scan` 支持 text / json / sarif / html 输出、内联忽略与基线抑制、规则级忽略（类型 × 路径）、`--fail-on` 门禁、`--min-severity` 过滤、`pytaint.toml` 项目配置与 `--exclude` 路径排除、YAML 规则与 `pytaint rules` 查看；过程间摘要覆盖参数、返回值与方法接收者（`self`）；字段敏感访问路径区分属性与常量下标，容器字面量与解包赋值按字段/元素粒度落位；Web 入口覆盖 `request.get_json()/get_data()`、`request.url/path/full_path/query_string` 与 Flask/Django 路由路径参数；示例项目检出 4 条路径；40 用例评测 P/R/F1 = 1.000；真实靶场泛化验证见 `docs/evaluation.md` 第 6 节。

| 里程碑 | 内容 | 状态 |
| --- | --- | --- |
| M0 | 仓库骨架、CLI、支持矩阵、CI | 已完成 |
| M1 | `ast` 索引 + 函数内 CFG | 已完成 |
| M2 | 过程内污点传播 + sanitizer | 已完成 |
| M3 | 调用图 + 函数摘要（过程间） | 已完成 |
| M4 | 规则 YAML、Django 路由、hop 链、SARIF | 已完成 |
| M5 | 40 用例标注集 + 消融 + 基线对比 | 已完成 |
| M6 | 文档、demo、release、公开仓库 | 已完成 |
| M7 | 抑制与基线、fail-on、HTML 报告、rules 子命令、DESER 规则 | 已完成 |
| M8 | 项目配置 `pytaint.toml`、路径排除、严重级过滤 | 已完成 |
| M9 | 方法接收者（`self`）污点摘要 | 已完成 |
| M10 | 规则级忽略（类型 × 路径 glob） | 已完成 |
| M11 | 字段敏感访问路径（属性 / 常量下标） | 已完成 |
| M12 | 容器字面量结构与解包赋值精度 | 已完成 |
| M13 | Web 入口覆盖扩展（请求方法/请求属性/路由参数）+ 真实项目泛化验证 | 已完成 |

## 安装

```bash
git clone https://github.com/hyl06luh/PyTaint.git
cd PyTaint
python -m pip install -e .
```

要求 Python 3.10 及以上。

## 使用

```bash
# 扫描一个项目目录，输出文本摘要
pytaint scan examples/vuln_flask

# 机器可读输出
pytaint scan examples/vuln_flask --format json

# 查看某个函数的控制流图（M1）
pytaint cfg examples/vuln_flask --function ping

# 导出全部函数的 CFG 为 Graphviz DOT（需本机安装 Graphviz 才能渲染）
pytaint cfg examples/vuln_flask --dot --out cfg.dot

# SARIF 报告（GitHub Code Scanning / 其他消费方）
pytaint scan examples/vuln_flask --format sarif --exit-zero > pytaint.sarif

# 自定义规则：在默认规则上追加/覆盖
pytaint scan examples/vuln_flask --rules ./my-rules.yaml

# HTML 单文件报告（含代码片段，已转义）
pytaint scan examples/vuln_flask --format html --exit-zero > report.html

# 内联忽略（写在 sink 行或上一行）：# pytaint: ignore / ignore[SQLI] -- 理由
#   os.system(cmd)  # pytaint: ignore[CMDI] -- 命令行固定

# 基线：生成一次，之后应用（命中基线的发现不进报告与退出码）
pytaint scan examples/vuln_flask --write-baseline pytaint-baseline.json
pytaint scan examples/vuln_flask --baseline pytaint-baseline.json

# 门禁阈值：默认 high；可选 medium / low / none
pytaint scan examples/vuln_flask --fail-on medium

# 查看当前加载的 source / sink / sanitizer
pytaint rules
pytaint rules --format json

# 排除路径 / 按严重级过滤
pytaint scan ./project --exclude "tests/*" --exclude venv
pytaint scan ./project --min-severity high

# 规则级忽略：按“漏洞类型 × 路径 glob”过滤（CLI 出现时替换配置中的 ignore）
pytaint scan ./project --ignore "SQLI:legacy/*" --ignore "*:tests/*"

# 项目配置：在项目根写 pytaint.toml（也可 --config 指定）
#   [tool.pytaint]
#   exclude = ["tests/*"]
#   fail-on = "medium"
#   baseline = "pytaint-baseline.json"
pytaint scan ./project

# 基准评测（40 用例；含消融与基线对比）
python benchmarks/generate_cases.py
python benchmarks/evaluate.py --ablation --baselines
```

输出示例：

```text
PyTaint 0.8.0 — Python Web 污点分析器
扫描路径: examples/vuln_flask
Python 文件: 1（解析失败 0）
函数: 6
类: 0
识别到的路由: 5
发现 4 条疑似污点路径:
  [HIGH] SQLI(CWE-89) app.py:23 sink=cursor.execute
      flow: app.py:20(request.args.get) -> app.py:23(execute)
  [HIGH] CMDI(CWE-78) app.py:31 sink=os.system
      flow: app.py:29(request.args.get) -> app.py:31(os.system)
  [MEDIUM] PATH(CWE-22) app.py:39 sink=open
      flow: app.py:37(request.args.get) -> app.py:39(open)
  [HIGH] XSS(CWE-1336) app.py:47 sink=flask.render_template_string
      flow: app.py:45(request.args.get) -> app.py:47(flask.render_template_string)
```

退出码：`--fail-on` 指定阈值（默认 `high`），达到该级别即返回 1；`--exit-zero` 等价于 `--fail-on none`；被内联忽略或基线条目抑制的发现不计入报告与退出码（输出会注明“已抑制 N 条”）；路径不存在或规则/基线加载失败返回 2。

## 支持矩阵

详见 [docs/supported.md](docs/supported.md)。

| 类别 | 支持情况 |
| --- | --- |
| source | Flask `request.args/form/json/cookies/headers/values/files/data/url/path/full_path/query_string` 与 `request.get_json()/get_data()`；Django `request.GET/POST/body/META/FILES` 与 `request.get_full_path()`；Flask/Django 路由路径参数（非数字/UUID 转换器） |
| sink | SQL 执行、`os.system`/`subprocess`、`eval/exec`、`open`、`render_template_string`、反序列化（`pickle/yaml/marshal`） |
| sanitizer | `escape`、`int/float`、`shlex.quote`、参数化查询识别（M2 起） |
| 过程间 | 直接调用 + 函数摘要（M3）；上下文敏感为进阶项 |
| 输出与集成 | text / json / sarif / html；内联忽略与基线；`--fail-on` 门禁；YAML 规则与 `rules` 子命令 |

## 明确的非目标

- 不做完整的 Python 解释器，不处理 `eval` 动态生成代码、元类魔法、运行时 monkey patch。
- 不做跨语言分析（模板中的 JS、前端代码）。
- 不建模全部 Flask/Django API，只覆盖 `docs/supported.md` 中列出的子集。
- 不追求 soundness 完备；以文档化的误报/漏报边界替代“支持一切”的承诺。

## 仓库结构

```text
pytaint/           分析器实现（frontend / analysis / models / report）
pytaint/data/rules 随包分发的默认规则（flask.yaml / django.yaml）
benchmarks/        40 个标注用例、生成器、评测器与结果（M5）
examples/          故意含漏洞的示例应用
tests/             pytest 用例
docs/              支持矩阵与设计文档
```

## 开发

```bash
python -m pip install -e ".[dev]"
python -m pytest
pytaint scan examples/vuln_flask --format json
```

## 演示

```bash
python scripts/demo.py     # 依次演示：扫描 → hop 链 → SARIF → CFG → 自定义规则 → 评测
```

5 分钟录屏脚本与讲解要点见 [docs/demo.md](docs/demo.md)。

## 文档

| 文档 | 内容 |
| --- | --- |
| [CHANGELOG.md](CHANGELOG.md) | 对外可见的变化；每个里程碑必须更新 |
| [docs/supported.md](docs/supported.md) | 支持矩阵与能力边界 |
| [docs/design.md](docs/design.md) | 架构与算法设计（随里程碑充实） |
| [docs/rules.md](docs/rules.md) | 规则 YAML 的 schema 与自定义方式 |
| [docs/configuration.md](docs/configuration.md) | `pytaint.toml` 字段、优先级与处理顺序 |
| [docs/evaluation.md](docs/evaluation.md) | 评测方法、40 用例构成、消融与基线结果 |
| [docs/report.md](docs/report.md) | 课程实践报告（背景、方法、评测与局限汇总） |
| [docs/demo.md](docs/demo.md) | 5 分钟演示脚本与录制检查清单 |
| [docs/devlog.md](docs/devlog.md) | 里程碑开发日志：决策、问题、验证数据 |
| [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) | 提交、测试与文档同步规范 |

文档与代码同步是本项目的硬性要求：能力边界变化必须更新 `supported.md`，里程碑收尾必须写 devlog，规则见 `CONTRIBUTING.md` 第 3 节。

## 局限（M13）

- 过程间为上下文不敏感摘要（0-CFA 风格）；调用按名字末段解析，同名方法共享摘要。
- 任意（非项目内）调用的返回值保守携带实参污点（如 `len(x)`）；`.execute`/`.open` 按方法名匹配，同名方法可能误报。
- 属性与常量下标按访问路径区分（字段敏感）；动态下标（`x[i]`，含负下标）、非恒定键或 `**` 展开退回容器级近似（合并到基础变量）；无路径可行性判定（SMT）。
- 常量键容器字面量与等长解包按字段/元素粒度落位（右侧先求值再写目标）；含 `*` 的解包或字面量退回整体赋值；变量别名不追踪（`alias = obj; alias.cmd = 污点` 不反映到 `obj.cmd`）；跨函数返回与传参不保留字段粒度。
- 路由路径参数仅对 Flask 装饰器路由与 Django 字面量 `urlpatterns` 生效（Django 视图按名字末段匹配、不解析 `include()`）；`int`/`float`/`uuid`/`any` 转换器参数不播种。
- 方法接收者按整体建模：接收者标签作用于全部 `self.attr` 读取，但方法内具体 source 只落在对应字段路径（不再连带污染兄弟字段）。
- hop 链封顶 8 跳，多路径汇合时保留较长链（非所有路径的真实并集）。
- Django 仅解析字面量 `urlpatterns`，`include()`/动态路由不解析。
- 基线按 (文件, 行, 类型, sink, source_kind) 精确匹配，源文件行号变化会使条目失效。
- 内联忽略只作用于注释所在行与下一行；注释里的理由文本仅作记录，不参与匹配。
- 规则级忽略按 (漏洞类型, finding 的文件路径 glob) 匹配，不按函数名或源码行。
- CFG 层近似口径见 `docs/supported.md` 第 7 节。

## License

[MIT](LICENSE)
