# PyTaint

PyTaint 是一个面向 Python Web 应用（Flask / Django）的静态污点分析器：不运行程序，追踪 HTTP 请求输入在代码中的传播，报告其到达危险操作的路径。

## 当前状态

**当前版本 0.9.3**：`pytaint scan` 支持 text / json / sarif / html 输出、内联忽略与基线抑制、规则级忽略（类型 × 路径）、`--fail-on` 门禁、`--min-severity` 过滤、`pytaint.toml` 项目配置与 `--exclude` 路径排除、YAML 规则与 `pytaint rules` 查看；过程间摘要覆盖参数、返回值与方法接收者（`self`）；字段敏感访问路径区分属性与常量下标，容器字面量与解包赋值按字段/元素粒度落位；Web 入口覆盖 `request.get_json()/get_data()`、`request.url/path/full_path/query_string` 与 Flask/Django 路由路径参数；同名调用作用域解析、星号解包逐元素、基线模糊匹配与安全内置调用不传播（M14）；示例项目检出 4 条路径；40 用例评测 P/R/F1 = 1.000；真实靶场泛化验证见 `docs/evaluation.md` 第 6 节。

| 里程碑 | 内容 | 状态 |
| --- | --- | --- |
| M0 | 仓库骨架、CLI、支持矩阵、CI | 已完成 |
| M1 | `ast` 索引 + 函数内 CFG | 已完成 |
| M2 | 过程内污点传播 + sanitizer | 已完成 |
| M3 | 调用图 + 函数摘要（过程间） | 已完成 |
| M4 | 规则 YAML、Django 路由、hop 链、SARIF | 已完成 |
| M5 | 40 用例标注集 + 消融 + 基线对比 | 已完成 |
| M6 | 文档、release、公开仓库 | 已完成 |
| M7 | 抑制与基线、fail-on、HTML 报告、rules 子命令、DESER 规则 | 已完成 |
| M8 | 项目配置 `pytaint.toml`、路径排除、严重级过滤 | 已完成 |
| M9 | 方法接收者（`self`）污点摘要 | 已完成 |
| M10 | 规则级忽略（类型 × 路径 glob） | 已完成 |
| M11 | 字段敏感访问路径（属性 / 常量下标） | 已完成 |
| M12 | 容器字面量结构与解包赋值精度 | 已完成 |
| M13 | Web 入口覆盖扩展（请求方法/请求属性/路由参数）+ 真实项目泛化验证 | 已完成 |
| M14 | 同名调用作用域解析、星号解包、基线模糊匹配、安全内置调用 | 已完成 |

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

# 门禁阈值：默认 high；可取值 medium / low / none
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
PyTaint 0.9.3 — Python Web 污点分析器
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
| 过程间 | 直接调用 + 函数摘要（M3） |
| 输出与集成 | text / json / sarif / html；内联忽略与基线；`--fail-on` 门禁；YAML 规则与 `rules` 子命令 |

## 适用范围

- 面向 Flask / Django 应用的静态污点分析，不依赖运行目标程序。
- 覆盖 `docs/supported.md` 中列出的 source / sink / sanitizer 子集；未列出的 API 默认不在支持范围内。
- 聚焦 Python 源码内的数据流；模板内 JS、前端代码与第三方库内部实现按规则入口/出口建模。
- 分析口径以可解释、可预期为原则，具体建模方式见 `docs/supported.md` 第 7 节。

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

## 文档

| 文档 | 内容 |
| --- | --- |
| [CHANGELOG.md](CHANGELOG.md) | 对外可见的变化 |
| [docs/supported.md](docs/supported.md) | 支持矩阵与建模口径 |
| [docs/design.md](docs/design.md) | 架构与算法设计 |
| [docs/rules.md](docs/rules.md) | 规则 YAML 的 schema 与自定义方式 |
| [docs/configuration.md](docs/configuration.md) | `pytaint.toml` 字段、优先级与处理顺序 |
| [docs/evaluation.md](docs/evaluation.md) | 评测方法、40 用例构成、消融与基线结果 |
| [docs/report.md](docs/report.md) | 项目报告（背景、方法、评测与设计取舍说明） |
| [docs/devlog.md](docs/devlog.md) | 里程碑开发日志：决策、问题、验证数据 |
| [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) | 提交、测试与文档同步规范 |

文档与代码同步是本项目的硬性要求：能力边界变化必须更新 `supported.md`，里程碑收尾必须写 devlog，规则见 `CONTRIBUTING.md` 第 3 节。

## 设计取舍

- 过程间采用上下文不敏感摘要（0-CFA 风格）；`self/cls.method()` 优先当前类，裸名调用优先同文件。
- 属性与常量下标按访问路径区分；动态下标、非恒定键、`**` 展开与非常规解包采用容器级整体合并口径，保持结果稳定可解释。
- 项目外调用按“接收者 + 实参”合并返回值污点；`len`/`bool`/`isinstance` 等安全内置调用不传播污点。
- 路由参数覆盖 Flask 装饰器路由与 Django 字面量 `urlpatterns`；`int`/`float`/`uuid`/`any` 转换器视为已约束输入。
- hop 链以 8 跳为展示上限；基线优先精确匹配，行号变化时使用忽略行号的模糊键。
- 其余建模口径见 `docs/supported.md` 第 7 节。

## License

[MIT](LICENSE)
