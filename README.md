# PyTaint

PyTaint 是一个面向 Python Web 应用（Flask / Django）的静态污点分析器：不运行程序，追踪 HTTP 请求输入在代码中的传播，报告其到达危险操作的路径。

> 课程背景：本项目为《软件分析技术》课程 Lab 自选题目，目标是交付一个具有实用价值的程序分析工具。

## 当前状态

**M0（仓库骨架）已完成**：可安装、可运行 `pytaint scan`、有测试与 CI；分析核心尚未接入，扫描只建立模块/函数/路由索引，`findings` 恒为空。

| 里程碑 | 内容 | 状态 |
| --- | --- | --- |
| M0 | 仓库骨架、CLI、支持矩阵、CI | 已完成 |
| M1 | `ast` 索引 + 函数内 CFG | 已完成 |
| M2 | 过程内污点传播 + sanitizer | 计划中 |
| M3 | 调用图 + 函数摘要（过程间） | 计划中 |
| M4 | Flask/Django 语义 + SARIF 报告 | 计划中 |
| M5 | 标注样例集 + 基线对比 | 计划中 |
| M6 | 文档、demo、release、公开仓库 | 计划中 |

## 安装

```bash
git clone <your-repo-url> PyTaint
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
```

当前（M0）输出示例：

```text
PyTaint 0.0.1 — M0 骨架
扫描路径: examples/vuln_flask
Python 文件: 1（解析失败 0）
函数: 2
类: 0
识别到的路由: 1
分析能力: 尚未接入（M1–M4），本次仅建立索引，findings 为空。
```

退出码：扫描成功为 0；路径不存在为 2。接入分析后，命中高危告警将返回 1，可用 `--exit-zero` 关闭（M2 起）。

## 支持矩阵

详见 [docs/supported.md](docs/supported.md)。M0 阶段只声明“计划支持”，不声称任何检测能力。

| 类别 | 计划支持（目标里程碑） |
| --- | --- |
| source | Flask `request.args/form/json/cookies/headers/files`（M4）；Django `request.GET/POST/body`（M4） |
| sink | SQL 执行、`os.system`、`subprocess`、`eval/exec`、`open`、`render_template_string`（M2 起） |
| sanitizer | `escape`、`int/float`、`shlex.quote`、参数化查询识别（M2 起） |
| 过程间 | 直接调用 + 函数摘要（M3）；上下文敏感为进阶项 |
| 输出 | text / json（M0）；SARIF（M4） |

## 明确的非目标

- 不做完整的 Python 解释器，不处理 `eval` 动态生成代码、元类魔法、运行时 monkey patch。
- 不做跨语言分析（模板中的 JS、前端代码）。
- 不建模全部 Flask/Django API，只覆盖 `docs/supported.md` 中列出的子集。
- 不追求 soundness 完备；以文档化的误报/漏报边界替代“支持一切”的承诺。

## 仓库结构

```text
pytaint/           分析器实现（frontend / analysis / models / report）
rules/             source / sink / sanitizer 的 YAML 规则（M4 启用）
benchmarks/        标注样例与 expected.jsonl（M5）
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
| [CHANGELOG.md](CHANGELOG.md) | 对外可见的变化；每个里程碑必须更新 |
| [docs/supported.md](docs/supported.md) | 支持矩阵与能力边界 |
| [docs/design.md](docs/design.md) | 架构与算法设计（随里程碑充实） |
| [docs/devlog.md](docs/devlog.md) | 里程碑开发日志：决策、问题、验证数据 |
| [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) | 提交、测试与文档同步规范 |

文档与代码同步是本项目的硬性要求：能力边界变化必须更新 `supported.md`，里程碑收尾必须写 devlog，规则见 `CONTRIBUTING.md` 第 3 节。

## 局限（M1）

- CFG 为语句级基本块：`with` / `match` / 嵌套函数与类定义按普通语句处理，不展开内部结构；`and`/`or` 短路不拆分节点（口径见 `docs/supported.md` 第 7 节）。
- `try` 的异常边以块为粒度；`break`/`return` 与 `finally` 的交互按顺序路径近似。
- 路由识别仅覆盖 `@app.route` / `@app.get` 等 Flask 装饰器形式；Django `urlpatterns` 在 M4 补。
- 嵌套函数、动态导入、`*args/**kwargs` 的解析尚未完整处理。
- 污点分析尚未接入：`scan` 的 `findings` 恒为空，M2 起填充。

## License

[MIT](LICENSE)
