# Changelog

本文件记录 PyTaint 的所有对外可见变化。
格式基于 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [SemVer](https://semver.org/lang/zh-CN/)。
每个里程碑合入时必须新增一个条目；未发布的变化放在 `Unreleased` 下。

## [Unreleased]

### M2 — 过程内污点分析（2026-12-12）

#### Added

- 污点抽象格 `pytaint/analysis/lattice.py`：`TaintLabel(site, kind)` + 标签集合幂集格。
- 过程内污点分析引擎 `pytaint/analysis/intra.py`：在 M1 CFG 上做前向 may 分析，worklist 求不动点；支持拼接/%/f-string/容器传播、循环回边传播、净化 kill、属性/下标写入的基础变量保守合并。
- 内置规则表 `pytaint/models/builtin.py`：Flask source 7 类、sink 12 类（含敏感参数位置声明）、sanitizer 8 类；`execute` 按方法名匹配（任意接收者），`os.system` 等按限定名匹配。
- `pytaint scan` 输出污点发现（text/json），含 source 位置、sink 位置与 flow 摘要；命中高危发现时退出码为 1，新增 `--exit-zero` 宽容模式。
- 测试新增 13 个用例（污点传播/净化/负例/去重/示例项目端到端 + CLI 退出码），合计 33 个全部通过。

#### Changed

- `scan` 的 JSON 输出新增 `stats.findings`，`analysis.enabled` 变为 `true`（破坏性：依赖旧空 `findings` 的脚本需更新）。
- CI 冒烟改为断言示例项目恰好 4 条发现（SQLI/CMDI/PATH/XSS）且 `--exit-zero` 下退出码为 0。

#### Fixed

- sink 匹配由“接收者名后缀”改为“方法名末段 + 限定名”两级语义：修复 `cur.execute`（接收者不叫 cursor）漏报。

#### Notes

- 示例项目 `examples/vuln_flask` 的预期结果：4 条发现（行 23/31/39/47），参数化查询的 `/safe` 不产生告警。
- 已声明近似：过程间不传播（M3）、import 别名与链式调用不解析、任意调用返回值保守携带实参污点、`.execute/.open` 方法名匹配可能误报（详见 docs/supported.md 第 7 节）。

### M1 — 函数级 CFG（2026-12-12）

#### Added

- 函数级 CFG 构建 `pytaint.frontend.cfg`：语句级基本块、虚拟出口块、九类边语义（fall / true / false / back / continue / break / except / return / raise）、基于 BFS 的不可达块标记。
- `pytaint cfg` 子命令：`--function` 按函数名/限定名过滤、`--format text/json` 汇总输出、`--dot` 导出 Graphviz DOT（`--out` 写文件）。
- `FunctionInfo` 新增 `node`（函数 AST 节点）与 `file` 字段，供分析层复用；`ProjectIndex.iter_functions()`。
- 测试新增 12 个用例（CFG 结构断言 + cfg 子命令 CLI 测试），合计 20 个全部通过。

#### Fixed

- 构建器在“循环结束后紧跟 return/raise”时未把挂起的 break 跳转汇入终止块的问题（由新增测试暴露后修复）。

#### Notes

- `pytaint scan` 的输出结构与退出码不变，无破坏性变更。
- DOT 的渲染需要本机安装 Graphviz；M0/M1 的 CI 不依赖它，仅做输出结构校验。

## [0.0.1] - 2026-12-12

里程碑：M0（仓库骨架）

### Added

- `pytaint scan` CLI：扫描目录或单个 `.py` 文件，输出 text / json 两种格式的索引摘要（文件数、函数数、类数、路由列表）。
- AST 索引层 `pytaint.frontend.parser`：模块 / 函数 / 类 / Flask 风格路由（`@app.route` 及 `@app.get/post/...` 快捷形式）识别；语法错误记录在 `errors` 中而不中断扫描。
- 支持矩阵 `docs/supported.md`：逐项声明当前能力、计划能力与明确不支持的边界。
- 规则占位 `rules/flask.yaml`、`rules/django.yaml`：source / sink / sanitizer 的 YAML 设计稿（加载器 M4 实现）。
- 示例应用 `examples/vuln_flask`：四类漏洞 + 一个参数化查询负例，作为 M2 起的固定回归目标。
- 基准集规范 `benchmarks/README.md`：`expected.jsonl` 标注格式与“漏洞类型 × 传播形态”的取样原则。
- 测试：8 个用例覆盖路由识别、快捷装饰器、语法错误容错、单文件扫描、CLI 输出与退出码。
- CI：GitHub Actions 在 Python 3.10/3.11/3.12 上运行 pytest 并对示例做冒烟扫描。

### Fixed

- 构建要求从 `setuptools>=68` 下调至 `>=64`：本机 setuptools 为 65.5，`>=68` 会触发构建隔离联网下载并长时间无输出；下调后配合 `--no-build-isolation` 可离线安装。
- 本机 setuptools 缺少 `bdist_wheel`：`--no-build-isolation` 安装前需先 `python -m pip install wheel`（2026-12-12 仓库迁移时确认并补装）。

### Notes

- M0 阶段 `findings` 恒为空数组，`analysis.enabled` 为 `false`；污点分析自 M2 起接入，届时本文件将新增 `Changed` 条目。
- 安装方式：`python -m pip install -e .`；如本机 setuptools 较旧，可加 `--no-build-isolation`。
