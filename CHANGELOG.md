# Changelog

本文件记录 PyTaint 的所有对外可见变化。
格式基于 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [SemVer](https://semver.org/lang/zh-CN/)。
每个里程碑合入时必须新增一个条目；未发布的变化放在 `Unreleased` 下。

## [0.9.3] - 2026-12-22

文档措辞整理。

### Changed

- README、报告、支持矩阵与评测文档统一采用“适用范围、设计取舍、建模口径”等中性表述；
- 代码注释、CLI 文案与校验错误信息同步为中性措辞。

## [0.9.2] - 2026-12-22

文档与文案整理。

### Changed

- 文档统一为现状描述：移除过程性事项章节与外部大纲引用，清理过时的测试名引用；
- CLI 路径参数帮助文案改为“要扫描的目录或文件”；示例忽略理由改为中性表述；
- 配置字段注释统一为“可省略”表述。

## [0.9.1] - 2026-12-22

全量复核修订。

### Changed

- 修正 `docs/report.md` 中的测试数量表述为“153 个 pytest 用例（另 45 个 subtests）”；
- `docs/supported.md` 第 7 节标题范围更新为 M1–M14；
- 示例应用数据库文件名改为 `app.db`；清理 CHANGELOG 0.8.1 条目中残留的辅助材料名称表述。

## [0.9.0] - 2026-12-22

精度改进（M14）：同名调用作用域解析、星号解包、基线模糊匹配、安全内置调用。

### Added

- 同名调用作用域解析：`self/cls.method()` 优先当前类（qualname 前缀）内的方法；裸名 `f()` 优先同文件内的函数；无类内/同文件候选时退回按名字末段合并（`_resolve_internal_candidates`）。
- 星号解包逐元素落位：目标恰有一个 `*`、右侧为不含 `*` 的字面量序列且长度足够时，前缀/后缀按位置落位，星号目标取剩余元素并集（如 `first, *rest = ("ok", q)` 中 `first` 干净、`rest` 受污染）。
- 基线模糊匹配：`load_baseline` 同时记录含行号精确键与忽略行号的模糊键（文件/类型/sink/source_kind）；`filter_findings` 精确键未命中时按模糊键匹配，行号变化不再使条目失效。
- 安全内置调用不传播污点：默认 sanitizer 新增 `len`、`bool`、`isinstance`、`issubclass`、`hash`、`id`、`type`、`callable`、`hasattr`、`any`、`all`（返回长度/布尔/类型等非字符串结果）。
- 测试新增 6 个（作用域解析 1、星号解包 3、基线模糊匹配 2；另默认规则断言补充），合计 153 个（另 45 个 subtests）全部通过。

### Changed

- `docs/supported.md`、`docs/design.md`（第 17 节）、README 边界说明同步 M14 口径；
- 原“星号解包退回整体赋值”的测试翻转为逐元素断言。

### Notes

- 40 用例评测 P/R/F1 仍为 1.000；`pyflakes` 0 告警。

## [0.8.2] - 2026-12-22

文档措辞调整。

### Changed

- 移除 README 的项目背景说明；文档统一改为中性技术措辞。
- `docs/report.md` 标题改为“PyTaint 项目报告”。

## [0.8.1] - 2026-12-22

文档与交付调整。

### Changed

- 清理交付内容：移除不再使用的辅助文档与脚本，并同步清理 README / CHANGELOG / design / devlog / CONTRIBUTING 中的对应表述。
- README 与 `docs/report.md` 补充完整的使用说明（安装、扫描各格式、CFG、规则、过滤与 CI 门禁、评测复现）。

## [0.8.0] - 2026-12-22

真实项目泛化验证 + Web 入口覆盖扩展（M13）。

### Added

- 规则 source 支持 `match: call`：`RuleSet` 新增 `source_calls`，`is_source_call` 命中显式 call 型 source 或 source 容器方法（`request.args.get`）；`pytaint rules`（text/json）输出 `source_calls`。
- 默认 source 扩展：Flask `request.url`、`request.path`、`request.full_path`、`request.query_string`（attr）与 `request.get_json`、`request.get_data`（call）；Django `request.FILES`（attr）与 `request.get_full_path`（call）。
- 路由路径参数作为 source：`parser.route_param_names` 解析 `<name>`/`<int:name>`/`<any(a,b):name>`/`(?P<name>...)`；Flask 按（文件, 视图 qualname）、Django 按视图名字末段匹配；`int`/`float`/`uuid`/`any` 转换器不播种；标签 `request.view_args.<name>`。
- 真实项目泛化验证（`docs/evaluation.md` 第 6 节）：`we45/Vulnerable-Flask-App` 2 条（SQLI+XSS）、`fportantier/vulpy bad/` 7 条 SQLI、`vulpy good/` 0 额外告警、`jasonhinds13/hackable` 2 条 SQLI；`lokori/flask-vuln`（Python 2）记为解析错误。
- Semgrep 基线（1.190.0）纳入 `benchmarks/evaluate.py --baselines`：case 级 9 TP / 2 FP / 19 FN（P=0.818，R=0.321），结果见 `docs/evaluation.md` 3.3 与 `benchmarks/results/`。
- 项目报告 `docs/report.md`（背景、方法、评测与边界汇总）。
- 测试新增 9 个（入口覆盖 7、规则加载 2），合计 147 个（另 45 个 subtests）全部通过。

### Changed

- `docs/rules.md`：source 支持 `attr`（缺省）与 `call`，补充 source 两种形式说明与校验口径；
- `docs/supported.md` / `README.md` / `docs/design.md`（第 16 节）同步 M13 入口覆盖与真实项目验证口径。

### Notes

- 40 用例评测 P/R/F1 仍为 1.000；`pyflakes` 0 告警。
- 真实靶场仅用于泛化验证，不参与调参。

## [0.7.0] - 2026-12-21

字段敏感延伸（M12）：容器字面量结构与解包赋值精度，附带一轮复检修复。

### Added

- 结构化字面量字段落位：常量键 `dict` 与不含 `*` 的 `list`/`tuple` 字面量按 `x["k"]`、`x[0]` 路径写入（支持嵌套，如 `{"inner": {"cmd": q}}` → `d["inner"]["cmd"]`）；读安全字段不再额外告警。
- 等长解包逐元素落位：`a, b = "safe", q` 只污染 `b`；右侧先整体求值再写目标，`a, b = b, a` 交换语义正确；右侧为变量时按常量下标字段逐元素读取（`pair = ("ok", q); first, second = pair`）。
- 链式赋值共享字面量结构（`a = b = {"cmd": q}`）；`AnnAssign`（`d: dict = {...}`）与海象表达式（`d := {...}`）同样走结构化赋值。
- 测试新增 16 个（字面量与解包），合计 138 个（另 45 个 subtests）全部通过。

### Changed

- 负整数下标（`arr[-1]`）按动态下标处理：序列从尾部计数与字典键无法静态区分，退回容器级口径，保证列表字段化后仍能检出。
- 建模口径补充声明（`docs/supported.md` 第 7 节）：非恒定键 / `**` 展开 / 含 `*` 解包退回整体；变量别名不追踪；跨函数返回与传参不保留字段粒度。

### Notes

- 40 用例评测 P/R/F1 仍为 1.000；`pyflakes` 0 告警；行覆盖率 91%。
- 复检未发现 M11 字段敏感回归；本轮修复了“负下标疑似独立字段”的隐患并补充了别名、跨函数字段粒度的边界声明。

## [0.6.0] - 2026-12-21

分析方法改进（M11）：字段敏感（访问路径）污点跟踪。

### Added

- 字段敏感污点：分析状态由“变量名 → 标签集合”扩展为“访问路径 → 标签集合”，属性访问（`obj.a`、`obj.inner.cmd`）与常量下标（`data["cmd"]`、`arr[0]`）按完整路径区分；写 `obj.cmd` 不再污染兄弟字段 `obj.safe`。
- 访问路径级强更新：`obj.cmd = "ls"` 只 kill 该字段污点；重绑基础变量（`obj = Holder()`）清除其全部字段路径；`del obj.cmd` 删除该路径；`obj.cmd += ...` 保留字段既有污点。
- 读取语义：读单个字段包含其后代字段（读整个对象才包含字段污点）；动态下标（`x[i]`）读/写退回容器级口径（合并到基础变量），保持 soundness 方向。
- 测试新增 12 个（字段隔离 4、强更新/重绑/del 3、soundness 兜底 2、source 属性下标 1、实参字段传递 1、方法内 `self` 字段隔离 1），合计 122 个全部通过。

### Changed

- 文档同步：`docs/supported.md` 第 7 节、`docs/design.md` 第 5.2 节与新增第 14 节、README 边界说明均改为“属性/常量下标字段敏感 + 动态下标容器级回退”口径。
- 40 用例基准集保持不变（便于跨版本对比）：全量配置仍为 28/28 TP、0 FP（P/R/F1 = 1.000）。

### Notes

- 方法接收者仍按整体建模：接收者标签在读取 `self.attr` 时经祖先路径生效，`self` 整体受污染时所有属性仍视为受污染；方法内具体 source 落入 `self.cmd` 后不再连带污染 `self.safe`。
- 容器字面量初始化（`d = {"a": request.args.get(...)}`）仍把污点记在基础变量上，读其任意字段仍视为受污染（整体口径，已写入 supported.md 第 7 节）。

## [0.5.0] - 2026-12-21

规则级忽略（M10），附带一轮全量代码复检修复。

### Added

- 规则级忽略：`pytaint.toml` 的 `[[tool.pytaint.ignore]]`（`rule` 漏洞类型或 `*`、`path` 路径 glob、可省略 `reason`）与 CLI `--ignore RULE:PATTERN`（可重复，出现时替换配置）；被忽略的发现计入“已抑制”统计与 `stats.suppressed`。
- 处理顺序扩展：内联忽略 → 基线抑制 → 规则级忽略 → `min-severity` → 渲染 / 写基线 / 退出码（`docs/configuration.md` 已更新）。
- 测试新增 9 个（规则忽略 7、复检回归 2），合计 110 个全部通过。

### Fixed

- `@staticmethod` 首参名为 `self`/`cls` 时被当作方法接收者、导致普通实参未检出；现按普通位置参数处理（依据 `FunctionInfo.decorators`）。
- 配置 `baseline` 指向尚不存在的文件且本次 `--write-baseline` 同路径时，先加载基线失败（退出 2）；现跳过加载、引导创建。

### Notes

- 本轮复检：`coverage run -m pytest` 行覆盖率 91%（核心 `analysis/intra.py` 87%、`config.py` 77%）；10/10 跨功能探针通过（接收者实参、staticmethod/classmethod、配置基线、cfg+exclude、min-severity 与写基线顺序等）。

## [0.4.0] - 2026-12-21

分析方法改进（M9）：方法接收者（`self`）污点建模。

### Added

- 接收者摘要：方法首个 `self`/`cls` 参数用独立符号标签 `receiver` 播种；`FuncSummary` 新增 `receiver_sinks`（接收者污点可达的方法内 sink）与 `return_receiver`（接收者污点可达返回值）。
- 过程间传播：调用点 `obj.m()` 的接收者污点经摘要传播——命中 `receiver_sinks` 时发现归位到 callee 内 sink 行；`return_receiver` 为真时调用结果携带接收者污点；支持 `self.inner()` 的接收者摘要传递组合与“self 作为实参传入 callee”的归因。
- 符号标签（`param#i` / `receiver`）与具体 source 明确隔离：方法内未受污染的接收者不会产生告警。
- 测试新增 4 个（构造器→方法 self sink、方法返回 self 属性、`self.inner()` 传递组合、未污染接收者负例），合计 101 个全部通过。

### Notes

- 接收者按整体建模（`self` 上任一属性被污染即视为 `self` 受污染），不区分属性（字段敏感在 0.6.0 实现）。
- 多级接收者链（`self.inner()`）的 flow 只显示最外层调用点，但 sink 行号仍归位到内层 sink（已写入 supported.md 第 7 节）。

## [0.3.0] - 2026-12-20

配置化改进（M8）：面向真实项目的项目级配置与过滤。

### Added

- `pytaint.toml` 项目配置（`[tool.pytaint]`，兼容 `[pytaint]`）：`exclude`、`rules`、`baseline`、`fail-on`、`min-severity`；目标目录/当前目录自动发现，`--config FILE` 指定、`--no-config` 关闭；CLI 显式参数优先；严格校验（退出码 2）。
- `--exclude PATTERN`（`scan` / `cfg`，可重复）：glob 排除目录/文件；无 `/` 模式按路径段匹配（`venv`、`tests`）；在索引阶段剪枝，`stats.files` 相应变化。
- `--min-severity low/medium/high`：报告与退出码只统计达到级别的发现（默认 low）。
- 依赖新增 `tomli>=2.0; python_version < "3.11"`（Python 3.10 无内置 `tomllib`）。
- 测试新增 9 个（排除 2、配置 6、严重级过滤 1），合计 98 个全部通过。

### Changed

- 处理顺序固定为：索引（exclude）→ 分析 → 内联忽略 → 基线抑制 → `min-severity` 过滤 → 渲染 / 写基线 / 退出码（见 `docs/configuration.md`）。

## [0.2.0] - 2026-12-20

可用性改进（M7）：让工具能接入日常 CI 流程。

### Added

- 抑制机制：内联忽略注释（`# pytaint: ignore`、`ignore[SQLI,CMDI] -- 理由`，作用于本行与下一行）与基线文件（`--write-baseline FILE` 生成、`--baseline FILE` 应用）；被抑制的发现不进报告与退出码，文本/JSON/HTML 显示“已抑制 N 条”。
- CI 门禁阈值 `--fail-on {high,medium,low,none}`（默认 high；`--exit-zero` 等价 `none`，保持兼容）。
- `--format html`：单文件 HTML 报告，含严重级徽标、flow、sink 行高亮代码片段（全部内容做 HTML 转义）。
- `pytaint rules [--rules FILE] [--format text|json]`：查看当前加载的 source/sink/sanitizer。
- 规则扩展：反序列化 sink（`pickle.loads/load`、`yaml.load/unsafe_load`、`marshal.loads`，DESER / CWE-502）与 Flask `request.data` source。
- 测试新增 15 个（抑制/基线、`--fail-on`、HTML、`rules` 子命令、DESER 规则），合计 89 个全部通过。

### Changed

- README 清除 M0 时期遗留的“findings 恒为空”等陈旧表述，支持矩阵与限制说明校准到 M7。
- 文本/JSON 输出新增 suppressed 计数（`stats.suppressed`）。

## [0.1.1] - 2026-12-12

补丁发布：严格复检后的健壮性修复。

### Fixed

- 源码读取兼容 UTF-8 BOM 与 GBK 回退（此前含 BOM 的文件被记为解析失败并整体跳过）。
- hop 链真正封顶 8 个位点（原实现为中间链 8 + sink = 9，超出文档声明）。
- `cfg --dot --out` 指向不存在目录时返回错误码 2，而不是抛出 traceback。
- 新增回归测试：BOM/GBK 源码、hop 上限、`--out` 错误路径，合计 74 个测试全部通过。

## [0.1.0] - 2026-12-12

首个公开发布版本：M0–M6 的全部功能、工程化与评测材料。

### M6 — 发布（2026-12-12）

#### Added

- 发布说明与公开仓库检查清单（LICENSE、`.gitignore`、无敏感信息、本地路径脱敏）。

#### Changed

- 版本号升至 `0.1.0`（`pyproject.toml`、`pytaint.__version__`）；
- CLI 横幅与 JSON `tool.stage` 从里程碑标识改为发布标识（`release`），避免版本与里程碑混淆；
- CI 安装改为 `pip install -e ".[dev]"`，修复 GitHub runner 上缺少 pytest 导致测试步骤失败的问题。

#### Fixed

- CI 依赖缺失（pytest 未安装）。

#### Notes

- 完整里程碑明细见下方 M5–M0 各节；评测方法见 `docs/evaluation.md`。

### M5 — 基准评测（2026-12-12）

#### Added

- 40 个标注用例（`benchmarks/cases/`，28 正例 + 12 负例），由 `benchmarks/generate_cases.py` 声明式生成，标注行号自动计算；覆盖 SQLI/CMDI/PATH/XSS/CODE 与拼接、f-string、容器、循环、跨函数、kwargs、import 别名、链式方法等传播形态。
- 评测器 `benchmarks/evaluate.py`：finding 级 precision/recall/F1、按类型细分、消融实验（no-sanitizer / no-interprocedural）、Markdown/JSON 报告写入 `benchmarks/results/`，支持 `--min-recall` 作为 CI 门禁。
- 基线适配 `benchmarks/baselines.py`：Bandit（`-r` 递归、空输出视为失败而非“无发现”）、Semgrep（未安装时标记 unavailable）。
- `analyze_project(..., interprocedural=False)` 开关，供消融实验使用。
- 测试新增 9 个用例（用例 schema、指标、消融方向、报告生成、类型归属、self 参数），合计 70 个全部通过；CI 增加评测步骤。

#### Fixed

- 内部函数解析只对“直接可调用形式”生效：修复 `open(path).read()` 的 `.read()` 与同名用户函数 `read` 碰撞后吞掉接收者求值、导致跨函数 PATH 未检出的问题（回归测试固化）。
- 复审修复：`type_breakdown` 改为按记录的真实命中下标归属（原按 `index < tp` 推断，多正例用例会错归）；普通函数中名为 `self/cls` 的参数不再跳过播种（原会导致过程间参数下标错位）；清理未用变量/导入（pyflakes 零告警）。

#### Notes

- 评测结果：PyTaint 28/28 TP、0 FP（precision/recall/F1 = 1.000）；消融显示去净化 5 个额外告警（召回不变）、去过程间 8 个未检出；Bandit case 级 0.778/0.750。
- Semgrep 本机未安装，适配器已实现；Pysa 不纳入（环境成本高，文档已声明）。
- 数据集为自建样例，结论的外推受 `docs/evaluation.md` 第 4 节适用范围说明。

### M4 — 规则、Django、hop 链与 SARIF（2026-12-12）

#### Added

- 规则外置：`pytaint/models/rules.py` 加载 YAML，默认规则随包分发（`pytaint/data/rules/flask.yaml`、`django.yaml`）；`--rules FILE` 在默认规则上扩展（同名 sink 覆盖），加载时校验 version/severity/cwe/positions/match。
- Django 路由：解析 `urlpatterns` 的 `path()/re_path()/url()`，`RouteInfo.framework="django"`；Django source 与 `mark_safe` 进入默认规则。
- 完整 hop 链：每个污点标签记录传播链（保序去重、封顶 8 跳），`Finding` 新增 `hops`；`flow` 展示全部中间位点。
- SARIF 2.1.0 输出：`--format sarif`，rules 去重、level 映射、`codeFlows.threadFlows` 绑定 hops；CI 新增 SARIF 生成与校验步骤。
- 过程间 kwargs：`FuncSummary.param_names` + 关键字实参按形参名映射到参数下标（原“已知缺口”测试翻转为正例）。
- 测试新增 12 个用例（规则加载/校验/自定义 sink、Django 路由、hop 链、SARIF、kwargs），合计 59 个全部通过。

#### Changed

- 默认规则来源从 `pytaint/models/builtin.py` 改为随包 YAML，硬编码表与仓库根 `rules/` 目录移除；规则参考迁至 `docs/rules.md`。
- `scan --format` 增加 `sarif`；`scan --rules` 可在默认规则上追加/覆盖。
- 依赖新增 `PyYAML>=6.0`（Package Data 随 wheel 分发）。

#### Fixed

- `--rules` 首版会整体替换默认规则（用户文件未写 source 时不报）；改为在默认规则基础上扩展。

#### Notes

- SARIF 的 `codeFlows` 依赖 M4 的 hops；无 hops 的发现不输出 codeFlows。
- 上下文敏感、字段敏感与路径可行性（SMT）不在本版本支持范围，见 docs/supported.md 第 7 节。

### M3 — 过程间摘要（2026-12-12）

#### Added

- 函数摘要 `pytaint/analysis/summary.py`：`return_params` / `return_concrete` / `param_sinks`（SinkSite 含文件/行/调用点分名/CWE）；项目内函数按“名字末段”建立调用索引（含方法调用，同名候选取并集）。
- `analyze_project` 改为两阶段：整项目迭代求摘要不动点，收敛后单次最终遍收集 findings（中间迭代不产出，避免重复）。
- 过程间传播：内部调用的返回值污点按摘要传播；实参污点命中 callee 的 `param_sinks` 时，发现归位到 callee 内 sink 行，flow 记录“source -> 调用点(callee) -> sink 行”；摘要传递组合使两跳以上链路收敛（`handle -> middle -> run` 用测试固化）。
- import 别名解析：parser 收集模块级绑定（别名 → 完整点分名），函数内 import 动态并入；`from os import system as cmd` / `import subprocess as sp` 均可命中（测试固化）。
- 链式调用末段匹配：`get_conn().cursor().execute(...)` 按属性名 `execute` 命中 sink（测试固化）。
- 污点标签的 kind 保留用户书写形式，sink 名报告解析后的完整点分名（如 `flask.render_template_string`）。
- `async for` / `async with` 的 CFG 与污点处理（M2 自查补齐，测试固化）。
- 测试新增 9 个用例（别名/链式/过程间返回值/参数到 sink/两跳链/kwargs 边界固化/async），合计 41 个全部通过。

#### Changed

- 扫描横幅更新为 “M3 过程间污点分析”；XSS 类 sink 名显示为解析后的完整点分名（如 `flask.render_template_string`）。
- `analyze_function` 签名变更（返回 `(FuncSummary, findings)`，新增关键字参数），对外入口 `analyze_project` 不变。

#### Fixed

- M2 自查修复：`async for`/`async with` 缺失导致的过程间/循环污点未检出（`1bbc60f`）。
- 摘要传递组合缺失导致的两跳链未检出（由新增测试暴露）。

#### Notes

- 已声明边界更新：上下文不敏感（0-CFA 风格）、kwargs 到项目内函数不映射（测试固化）、按名字末段解析调用（详见 docs/supported.md 第 7 节）。

### M2 — 过程内污点分析（2026-12-12）

#### Added

- 污点抽象格 `pytaint/analysis/lattice.py`：`TaintLabel(site, kind)` + 标签集合幂集格。
- 过程内污点分析引擎 `pytaint/analysis/intra.py`：在 M1 CFG 上做前向 may 分析，worklist 求不动点；支持拼接/%/f-string/容器传播、循环回边传播、净化 kill、属性/下标写入的基础变量整体合并。
- 内置规则表 `pytaint/models/builtin.py`：Flask source 7 类、sink 12 类（含敏感参数位置声明）、sanitizer 8 类；`execute` 按方法名匹配（任意接收者），`os.system` 等按限定名匹配。
- `pytaint scan` 输出污点发现（text/json），含 source 位置、sink 位置与 flow 摘要；命中高危发现时退出码为 1，新增 `--exit-zero` 宽容模式。
- 测试新增 13 个用例（污点传播/净化/负例/去重/示例项目端到端 + CLI 退出码），合计 33 个全部通过。

#### Changed

- `scan` 的 JSON 输出新增 `stats.findings`，`analysis.enabled` 变为 `true`（破坏性：依赖旧空 `findings` 的脚本需更新）。
- CI 冒烟改为断言示例项目恰好 4 条发现（SQLI/CMDI/PATH/XSS）且 `--exit-zero` 下退出码为 0。

#### Fixed

- sink 匹配由“接收者名后缀”改为“方法名末段 + 限定名”两级语义：修复 `cur.execute`（接收者不叫 cursor）未检出。

#### Notes

- 示例项目 `examples/vuln_flask` 的预期结果：4 条发现（行 23/31/39/47），参数化查询的 `/safe` 不产生告警。
- 建模口径：过程间不传播（M3）、import 别名与链式调用不解析、任意调用返回值合并携带实参污点、`.execute/.open` 方法名匹配可能额外告警（详见 docs/supported.md 第 7 节）。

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
- 支持矩阵 `docs/supported.md`：逐项声明当前能力与明确不在默认范围的边界。
- 规则占位 `rules/flask.yaml`、`rules/django.yaml`：source / sink / sanitizer 的 YAML 设计稿（加载器 M4 实现）。
- 示例应用 `examples/vuln_flask`：四类漏洞 + 一个参数化查询负例，作为 M2 起的固定回归目标。
- 基准集规范 `benchmarks/README.md`：`expected.jsonl` 标注格式与“漏洞类型 × 传播形态”的取样原则。
- 测试：8 个用例覆盖路由识别、快捷装饰器、语法错误容错、单文件扫描、CLI 输出与退出码。
- CI：GitHub Actions 在 Python 3.10/3.11/3.12 上运行 pytest 并对示例做冒烟扫描。

### Fixed

- 构建要求从 `setuptools>=68` 下调至 `>=64`：本机 setuptools 为 65.5，`>=68` 会触发构建隔离联网下载并长时间无输出；下调后配合 `--no-build-isolation` 可离线安装。
- 本机 setuptools 缺少 `bdist_wheel`：`--no-build-isolation` 安装前需先 `python -m pip install wheel`（2026-12-12 仓库迁移时确认并补装）。

### Notes

- M0 阶段 `findings` 恒为空数组，`analysis.enabled` 为 `false`；污点分析自 M2 起接入，见 M2 的 `Changed` 条目。
- 安装方式：`python -m pip install -e .`；如本机 setuptools 较旧，可加 `--no-build-isolation`。
