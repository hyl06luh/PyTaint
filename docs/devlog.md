# 开发日志（Devlog）

按里程碑记录关键决策、问题与数据。作用：给读者看演进过程，给开发者自己留决策依据。每个里程碑收尾时新增一节；中间的重大返工也单独记录。

## M0 — 仓库骨架（2026-12-12）

### 目标与结果

建立可安装、可运行、可测试的仓库骨架。结果：`pytaint scan` 可用，8 个测试通过，CI 就绪。

### 决策记录

1. **M0 就交付“能跑的 CLI”，而不是空目录。**
   理由：纵向切片能让后续每个里程碑都有可运行产物；把 CLI、报告渲染、退出码这些“接缝”最先定下来，避免 M4 才发现接口不匹配。
2. **索引层放在 `frontend/parser.py`，返回 `ProjectIndex` 数据类，而不是直接打印。**
   理由：M1 的 CFG 构建和 M2 的数据流都需要以函数为单位遍历，索引层是它们共同的输入；CLI 只负责展示。
3. **路由识别只支持 Flask 装饰器形式，Django `urlpatterns` 留到 M4。**
   理由：目标场景以 Flask 为主；Django 路由是配置对象而非装饰器，建模方式不同，M0 硬塞会引入半成品。
4. **语法错误不中断扫描，记入 `errors`。**
   理由：真实项目常有生成文件或模板代码；分析器应当“部分可用”而不是“一错全停”。
5. **规则先用 YAML 占位，加载器放 M4。**
   理由：M2 的 sanitizer/sink 先硬编码最小集合跑通，再抽象成规则文件；过早抽象容易为不存在的需求设计接口。
6. **构建要求 `setuptools>=64`。**
   理由：本机 setuptools 65.5，`>=68` 触发构建隔离联网下载且长时间无输出；下调后 `--no-build-isolation` 可离线安装。CI 在 GitHub 上不受影响。

### 边界（已写入 docs/supported.md）

- 仅语法级索引；嵌套函数、动态导入、`*args/**kwargs` 未完整处理。
- 路由路径取装饰器第一个字符串常量参数，取不到记 `<dynamic>`。

### 验证数据

- `python -m pytest`：8 passed。
- `pytaint scan examples/vuln_flask --format json`：`files=1, functions=6, classes=0, routes=5`，路由 `/search /ping /download /hello /safe`，与示例 README 的预期一致。
- `pytaint --version` → `pytaint 0.0.1`（editable 安装，入口点可用）。

### M1 待办承接

- `frontend/cfg.py`：基本块与边；`while/for` 回边、`try/except/finally`、短路求值是正确性关键。
- 新增 `pytaint cfg --dot` 子命令，用图输出验证 CFG，测试对 `examples/vuln_flask` 全部 6 个函数建图成功。

## M1 — 函数级 CFG（2026-12-12）

### 目标与结果

为每个函数构建语句级 CFG，并提供 `pytaint cfg` 子命令用于验证与可视化。结果：`frontend/cfg.py` 完成，20 个测试全部通过，示例应用 6 个函数全部建图且无不可达块。

### 决策记录

1. **语句级基本块，直接以 AST 语句为块内容，不建三地址码 IR。**
   理由：污点分析只需要“语句定义了什么、使用了什么”，AST 已可直接提供；中间 IR 会引入一次有损翻译和额外维护成本。原计划中的 `frontend/ir.py` 从仓库结构中移除（README 已同步）；若 M3 摘要需要更细粒度，再评估引入。
2. **`and`/`or` 短路不拆分为独立 CFG 节点（修订 M0 计划）。**
   理由：语句级 CFG 拆表达式会让块数量爆炸、可读性变差；短路语义本质是“路径条件”，M2 在分支边上做守卫合取即可表达。这是对 M0 devlog“待办承接”中短路边计划的口径修订，`docs/supported.md` 第 7 节同步声明。
3. **`break` 用“循环上下文收集 + 挂起跳转”实现。**
   `break` 的目标块要跳过 `else` 子句，且目标在循环结束前还不存在；因此记录到 `_LoopCtx.breaks`，循环结束后并入 `pending_jumps`，连接到循环后第一个新块。该机制同时正确处理了嵌套循环（内层 break 在外层体内汇入下一条语句）。
4. **`try/finally` 按顺序路径近似。**
   `return`/`break` 与 `finally` 的精确交互不重建；异常边以块为粒度从 try 体区域指向第一个 handler，未匹配异常经 finally/handler 链尾以 `raise` 语义连到虚拟出口。口径已写入 `supported.md` 第 7 节与 `design.md` 4.4。

### 过程中的问题

- 首次运行 12 个新测试全部失败：`_CFGBuilder` 漏初始化 `exit_id` 属性——测试先行暴露了它。
- 修复后发现第二个真问题：循环后紧跟 `return` 时，挂起的 break 跳转没有汇入 return 块而是落到了函数出口（`break_dst=7 != return_block=6`）。原因是终止语句路径没有 `_flush_pending`，已修复并保留回归测试。
- 有 4 个失败是测试预期本身写错（线性函数两语句即两块；`search` 函数无分支/循环，却被断言存在 `back`/true 边）。按“测试先于实现固化行为”的原则，修正的是测试而不是实现。

### 验证数据

- `python -m pytest`：20 passed（M0 8 个 + M1 12 个）。
- `pytaint cfg examples/vuln_flask --function ping`：blocks=5, edges=4, unreachable=0，块序列 entry → Assign@L29 → Expr@L31 → Return@L32 → exit，与源码逐行对应。
- `pytaint cfg examples/vuln_flask --dot --out out_ping.dot`：DOT 括号配平、节点/边齐全；本机未装 Graphviz，渲染验证留待 CI/Linux 环境。
- `pytaint cfg --function no_such_fn`：返回码 2，报“找不到函数”。

### 工程备注（2026-12-12）

- 仓库从早期的本地 `soft1` 目录迁移至当前工作区（同盘移动，与相关文档同处一处）；git 历史不受影响。发布前已脱敏本地绝对路径。
- 迁移后重新执行 editable 安装时暴露本机环境缺口：setuptools 缺 `bdist_wheel`，`--no-build-isolation` 安装失败且会先卸载旧链接。补装 `wheel` 后恢复。此前的 M0“安装成功”实际依赖一次被中断的安装残留，未真正验证过干净安装路径——已在 CHANGELOG 补记。

### M2 待办承接

- `analysis/lattice.py`：污点标签集合格与并运算；`analysis/intra.py`：在 CFG 上跑 worklist 不动点。
- 语句级 def/use 提取（赋值目标、调用实参、f-string/拼接/容器）。
- source/sink/sanitizer 先以最小硬编码集合接入（规则加载器仍留 M4）。
- `findings` 开始填充；命中高危 sink 时 CLI 退出码置 1，提供 `--exit-zero`。

## M2 — 过程内污点分析（2026-12-12）

### 目标与结果

在 M1 CFG 上实现前向 may 污点分析，`pytaint scan` 输出真实漏洞发现。结果：示例项目恰好报出 4 条路径（SQLI/CMDI/PATH/XSS，行 23/31/39/47），参数化查询负例 `/safe` 不报；33 个测试全部通过。

### 决策记录

1. **变量级事实 + 属性/下标写入合并到基础变量，不做字段敏感。**
   理由：MVP 先保证 sound 方向（写字段即认为容器被污染不会漏报），字段级访问路径是精度优化，推迟到 M3/M4；近似已写入 supported.md 第 7 节。
2. **sink 声明敏感参数位置，而不是给参数化查询写专门规则。**
   `execute` 只检查第 0 个参数（SQL 字符串本身），参数里的污点不算数——负例 `/safe` 因此天然通过，不需要“参数化查询识别”这类容易漏的启发式。
3. **净化函数调用是格上的 kill。**
   `int()`/`escape()` 等的返回值直接置为干净集合；这是数据流分析意义上的强更新。
4. **任意调用的返回值保守携带“接收者 + 实参”污点。**
   `len(x)` 也会污染——以可控误报换不漏报，误报来源在 supported.md 明示；M3 用函数摘要精确化。
5. **sink 匹配采用两级语义（修订首版设计）。**
   首版按“接收者名后缀”匹配 `cursor.execute`，导致 `cur.execute` 漏报（测试先行暴露）。改为：限定名模式（`os.system`）走限定匹配，方法名模式（`execute`/`open`）匹配调用名末段。代价是无类型信息下的潜在误报（如 `ThreadPoolExecutor.execute`），已声明。
6. **`Finding.sink` 记录实际调用的点分名而非规则模式。**
   报告里 `cur.execute` 比模式名 `execute` 更有诊断价值；规则身份用 `vuln_type + CWE` 表达。

### 过程中的问题

- 首跑 13 个新测试失败 2 个：一是 `cur.execute` 漏报（决策 5 的来源），二是我把“跨行号的两次 sink 调用”误当成可去重项——去重键 (文件, sink 行号, sink, source) 本身是对的，修正的是测试预期。
- 期间自查 M0/M1 时还修复了异常边区域划分的两个真 bug（exit 块被划入 try 体区域、orelse 误入异常区域），见 `207c6a2`。

### 验证数据

- `python -m pytest`：33 passed（M0 8 + M1 15 + M2 13，含 3 个 M1 自查新增不变式测试）。
- `pytaint scan examples/vuln_flask --exit-zero`：4 条发现，`[HIGH] SQLI app.py:23`、`[HIGH] CMDI app.py:31`、`[MEDIUM] PATH app.py:39`、`[HIGH] XSS app.py:47`，flow 均为 source→sink 两跳；`/safe` 无告警。
- 退出码：带高危发现默认返回 1；`--exit-zero` 返回 0（测试覆盖）。
- CI 冒烟已同步为断言 4 条发现。

### M3 待办承接

- 调用图 + 函数摘要（`analysis/summary.py`）：参数→返回/参数→sink 传播，解决 `get_db().cursor()` 链式调用与跨函数污点。
- import 别名解析（模块级 Import/ImportFrom 追踪），减少 `from os import system` 的漏报。
- 字段敏感访问路径与更精确的传播边记录，为完整 hop 链做准备。

## M3 — 过程间摘要（2026-12-12）

### 目标与结果

实现项目内函数摘要与过程间传播：跨函数污点、import 别名、链式调用 sink 匹配。结果：41 个测试全部通过；示例项目 4 条发现不变；两跳链（handle→middle→run）正确归位到 run 内的 sink 行。

### 决策记录

1. **摘要三要素 + 符号参数标签，而不是完整的“参数→参数”传播矩阵。**
   `return_params` / `return_concrete` / `param_sinks` 覆盖了实际需要的两类跨函数流（返回值携带、参数直达 sink）；“参数→参数”（`g(a,b)` 把 a 的污点写进 b）留作 M4，避免摘要结构过早复杂化。
2. **整项目迭代求摘要不动点，而不是拓扑序。**
   递归与相互调用无需先排序；收敛由摘要集合的单调增长保证，迭代上限 `max(3, n+1)` 防御性截断。中间迭代的 findings 全部丢弃，只有收敛后的最终遍产出——否则会产出基于旧摘要的重复/不完整报告。
3. **调用按“名字末段”解析，无类型信息。**
   `self.helper()` 与模块级 `helper()` 都能命中；同名候选合并摘要。代价是名字碰撞带来的不精确，已写入 supported.md 第 7 节；类型推断超出项目范围。
4. **标签 kind 保留用户书写形式，匹配用别名解析后的名字。**
   首版把 `request.args.get` 显示成 `flask.request.args.get`（解析后真名），显示噪声大；改为“解析用于匹配、显示用原名”，sink 名例外——报告解析后的完整点分名（如 `flask.render_template_string`）更利于定位真实来源。
5. **kwargs 到项目内函数不映射，用测试固化为已知局限。**
   位置参数之外（kwargs、`*args` 展开）的对应关系需要形参名信息与更细的调用约定，M3 明确不做；测试 `test_keyword_argument_to_internal_call_is_documented_gap` 防止未来无意识破坏该边界声明。
6. **摘要传递组合（callee 的 param_sinks 继承给 caller 参数）。**
   首版两跳链（handle→middle→run）0 发现——middle 的摘要没有继承 run 的 sink 位点。修复后收敛，测试固化。这是本次唯一由测试暴露的实现缺陷，其余 4 个失败均为测试断言写错（行号硬编码、解析后 sink 名）。

### 验证数据

- `python -m pytest`：41 passed（M0 8 + M1 15 + M2 14 + M3 9，含 async 补齐用例）。
- `pytaint scan examples/vuln_flask --exit-zero`：4 条发现不变（行 23/31/39/47）；XSS sink 名显示为 `flask.render_template_string`（解析后真名）。
- 过程间用例：别名（`run_cmd`→`os.system`）、模块别名（`sp.run`→`subprocess.run`）、链式调用、内部返回值传播、参数直达 sink（flow 三跳 `source -> 调用点(run) -> m.py:6(os.system)`）、两跳链各 1 条发现，kwargs 负例 0 条。

### M4 待办承接

- 规则外置 YAML（加载器替换 `models/builtin.py` 硬编码表）+ SARIF 输出。
- 完整 hop 链：传播边记录 + 路径可行性判定（SMT）。
- kwargs/`*args` 到内部调用的映射、字段敏感访问路径、上下文敏感开关。
- 基准评测（M5）：40 个标注样例 + Bandit/Semgrep/Pysa 对比。

## M4 — 规则、Django、hop 链与 SARIF（2026-12-12）

### 目标与结果

完成规则外置、Django 路由、完整 hop 链、SARIF 与过程间 kwargs 映射。结果：59 个测试全部通过；示例项目 4 条发现不变；`--format sarif` 产出 2.1.0 报告，每条结果带 codeFlow。

### 决策记录

1. **默认规则随包分发（`pytaint/data/rules/*.yaml`），而不是仓库根 `rules/`。**
   安装后 `importlib.resources` 仍能读到；根目录规则需复制才能被 installed CLI 使用，容易产生两份不同步的真相。原 `rules/` 目录已删除，参考文档迁至 `docs/rules.md`。
2. **`--rules` 的语义是“在默认规则上扩展”，不是替换。**
   首版按纯替换实现，测试立即暴露：用户只写 sink 增量时，默认 source 全部失效、整份扫描 0 发现。现在用户文件只需写增量或要覆盖的同名 sink。
3. **规则加载严格校验（version/severity/cwe/positions/match），坏规则直接报错。**
   静默忽略会让“规则写了但没生效”变成难查的假阴性；宁可启动失败。
4. **hop 链以“标签 → 位点序列”存放，而不是按变量存最近位点。**
   每个标签一条链（保序去重、封顶 8 跳）实现简单，足以支撑 flow 与 SARIF codeFlows；代价是多路径汇合时保留“更长的那条链”，不保证是所有路径的真实并集（已声明）。
5. **`Finding.hops` 作为新字段（默认空元组），不破坏既有 JSON 消费方；SARIF 只在有 hops 时输出 codeFlows。**
6. **Django 只解析字面量 `urlpatterns` 列表。**
   `include()`、运行时拼接、自定义路由器不解析（无执行语义），避免“看起来支持、实际漏路由”的假象；已写入 supported.md。

### 过程中的问题

- `--rules` 首版整体替换默认规则 → 集成测试 0 发现；改为 base 合并后修复。
- kwargs 映射实现后，M3 固化的“已知缺口”负例测试按预期翻转为正例，测试与 supported.md 同步更新（这是“用测试固化边界”的正常流程，不是回归）。

### 验证数据

- `python -m pytest`：59 passed（新增规则 7 + Django 2 + hop 1 + SARIF 4 + kwargs 1，含既有回归）。
- `pytaint scan examples/vuln_flask --format sarif --exit-zero`：SARIF 2.1.0，4 条 result，每条 codeFlow 2 个位点。
- `pytaint scan --rules custom.yaml`：自定义 sink `danger_sink` 可触发发现（测试覆盖）；非法规则（缺 cwe / 非法 severity / version≠1）报错退出。
- 规则加载走包内资源：`default_ruleset()` 在安装态可用（editable 安装下验证；wheel 打包声明了 package-data）。

### M5 待办承接

- `benchmarks/cases/` 填充 40 个标注样例（漏洞类型 × 传播形态正交），`expected.jsonl` 驱动评测脚本；
- 与 Bandit、Semgrep（必要时 Pysa）对比 precision/recall/耗时；消融实验（关闭净化/过程间/方法名匹配）；
- 报告模板与图表数据落盘到 `benchmarks/results/`（不入库大文件，保留摘要）。

## M5 — 基准评测（2026-12-12）

### 目标与结果

建立 40 用例标注集、finding 级评测器、消融与基线对比。结果：全量配置 28/28 TP、0 FP（P/R/F1=1.000）；消融与 Bandit 对比数据见 `docs/evaluation.md`；68 个测试全部通过。

### 决策记录

1. **用例声明式生成而非逐个手写。**
   40 个目录 × 2 文件手写易产生行号漂移与遗漏；生成器用“标记 → 行号”自动定位，清单本身就是数据集文档。生成器确定性，CI 可校验与提交内容一致。
2. **指标用 finding 级 (文件, 行, 类型) 匹配，而不是 case 级。**
   case 级只看“是否报告”，无法体现误报与多漏洞场景；finding 级更严格，也更适合与标注对照。基线（Bandit）只提供行级信息，故基线对比退回 case 级并在文档中说明口径差异。
3. **消融用 API 开关而不是复制规则文件。**
   `interprocedural=False` 让项目内调用退化为保守规则；no-sanitizer 用空净化集构造 RuleSet。两者都不改默认行为，避免评测代码与产品代码分叉。
4. **基线适配器把“工具报错”与“无发现”区分开。**
   Bandit 首版不带 `-r`，stdout 为空被误判为“0 检测”；现在空 JSON 返回 None，评测表标记工具不可用，避免假结论。
5. **自建数据集的风险显式写进文档。**
   规则与用例同源存在“贴实现”风险；通过 12 个负例 + 消融 + 真实基线对比缓解，并在 evaluation.md 第 4 节列出威胁。

### 过程中的问题

- 首轮评测 recall=0.964：`open(path).read()` 的 `.read()` 被名字末段解析误判为项目内函数 `read`，内部调用分支提前返回，接收者 `open(path)` 从未求值。修复为“只有直接可调用形式才走摘要”，回归测试固化（`fix(analysis)` 提交）。
- 评测器以脚本方式运行时 `benchmarks` 包不在 `sys.path`，补脚本模式路径修正。
- 用例清单里别名场景的 sink 名是解析后的真名（`os.system`），schema 测试对源码行的 token 断言过严，改为“别名场景退化为该行必须是调用”。

### 验证数据

- `python -m pytest`：70 passed（M0–M4 61 + M5 9）。
- `python benchmarks/evaluate.py --ablation --baselines`：full 28/0/0（P/R/F1=1.000，0.06s）；no_sanitizer 28/5/0（0.849/1.000）；no_interprocedural 20/0/8（1.000/0.714）；Bandit case 级 21/6/7（0.778/0.750）。
- `benchmarks/results/summary.{json,md}` 由评测器生成，CI 以 `--min-recall 0.95` 作为门禁。

### M5 复审（2026-12-12）

对 M0–M5 做了一次完整复审（测试、评测、CLI 三格式、跨文件探针、pyflakes、wheel 打包与独立 venv 安装），修复：

- `benchmarks/evaluate.py` 的类型归属改用真实命中下标（`details.matched`），不再依赖“命中都在前面”的隐含假设；
- 普通函数里名为 `self/cls` 的参数不再被跳过（只有方法才跳过），避免调用点参数下标错位；
- 清理 `cfg.py` 未用变量、`render.py`/测试中的未用导入；`docs/supported.md` 补充“声明 positions 的 sink 不检查关键字实参”的限制；
- 文档里程碑口径校正：SMT 改为“未排期（可选）”，design 第 8 节只保留 M6，README 局限标题更新到 M5。

验证：70 passed、pyflakes 0 告警、评测 P/R=1.0；wheel 含 `pytaint/data/rules/*.yaml` 与入口点，独立 venv 安装后 `pytaint scan` 正常产出 4 条发现。

### M6 待办承接

- README 收尾：安装/使用/支持矩阵/评测摘要/局限/许可证一页可读；
- 发布：版本号、release tag、公开仓库与 LICENSE 检查；
- 可选：Semgrep 环境补齐后重跑基线；真实小项目泛化验证。

## M6 — 发布（2026-12-12）

### 目标与结果

完成 README 收尾、版本号与发布检查。结果：版本 `0.1.0`；wheel 构建并在独立 venv 安装验证；发布 tag `v0.1.0`。

### 决策记录

1. **版本号从 0.0.1 直接升到 0.1.0，而不是 1.0.0。**
   功能完整但仍是小型项目规模（启发式调用解析、无字段敏感），1.0.0 会误导使用者；0.1.0 表示“首个可用版本”。
2. **CLI 横幅去掉里程碑编号。**
   横幅原先显示“M4 规则驱动污点分析”，发布后里程碑编号对使用者无意义；改为 `PyTaint 0.1.0 — Python Web 污点分析器`，JSON 的 `tool.stage` 置为 `release`。cfg 子命令仍保留 `M1`（表示该功能引入的里程碑）。
3. **发布前脱敏本地路径与检查敏感信息。**
   devlog 中迁移记录曾包含本机绝对路径；已改为“早期 soft1 目录/当前工作区”。全仓检索 password/api_key/secret 无命中。
4. **CI 依赖修复属于发布阻塞项。**
   CI 只装 `-e .` 而不装 dev extras，GitHub runner 上没有 pytest；改为 `-e ".[dev]"`，否则公开仓库首跑即红。

### 发布检查（本地已完成）

- `python -m pytest`：70 passed；`pyflakes`：0 告警；评测 P/R=1.0；
- `python -m pip wheel .`：wheel 含 `pytaint/data/rules/*.yaml` 与入口点；
- 独立 venv 安装 wheel：`pytaint --version` = 0.1.0，示例扫描 4 条发现；
- `git tag v0.1.0` 已打；`LICENSE`（MIT）、`.gitignore`、无敏感信息。

### 需要人工完成的事项

- 在 GitHub 创建公开仓库并推送 `main` 与全部 tag；
- 首次 push 后确认 CI 在 3.10/3.11/3.12 全绿（本机无法替代远端运行）；
- 可选：安装 Semgrep 后重跑 `--baselines`；选一个真实小型 Flask 项目做泛化验证并记录到 evaluation.md。

## 发布后严格复检（0.1.1，2026-12-12）

对 M0–M6 全部代码做逐行重读 + 17 项构造性对抗检查（递归/互递归、tuple 解包、海象、推导式、方法 self、别名链、try/finally 净化、条件净化、BOM、空目录、语法错误、SARIF 空结果、medium 退出码、hop 上限、sink kwargs 语义、CLI 错误路径），15 项首轮通过、2 项失败，修复后 17/17 通过。

修复：

- **BOM 源码被跳过**：`read_text(encoding="utf-8")` 保留 BOM 导致 `ast.parse` 失败，整文件被记为解析错误；改为先 `utf-8-sig`、再 GBK 回退（`_read_source`），BOM/GBK 均有回归测试。
- **hop 链超限**：中间链封顶 8 后还要追加 sink，实际报告 9 个位点；改为按“source + 中间 + 预留位（sink/调用点）”预算裁剪中间跳点，保证 `hops` ≤ 8。
- **`cfg --out` 目录不存在**：原先抛 traceback；改为 stderr 报错 + 退出码 2，测试固化。

验证：74 passed、pyflakes 0 告警、评测 P/R=1.0、wheel 0.1.1 元数据与包数据正确。语义化版本处理：修复改变已发布行为，记为 `0.1.1` 补丁而非移动 `v0.1.0` 标签。

## M7 — 可用性迭代（0.2.0，2026-12-20）

### 目标与结果

在现有架构上补充面向日常 CI 的能力：抑制/基线、`--fail-on` 阈值、HTML 报告、`rules` 子命令、反序列化规则。结果：89 个测试全部通过；40 用例评测 P/R/F1 仍为 1.000。

### 决策记录

1. **抑制做成分析后的后过滤层（`report/suppress.py`），分析核心不感知。**
   四种输出与退出码天然使用同一份过滤结果；引擎保持纯粹，测试无需到处传 ignore 上下文。
2. **内联忽略作用于“本行 + 下一行”，可按类型，理由只记录。**
   与常见 linter 直觉一致（注释可写在 sink 上一行）；理由不参与匹配避免解析歧义。
3. **基线键用可读字符串 `文件|行|类型|sink|source_kind`，不引入哈希指纹。**
   diff 可读、可人工编辑；代价是行号变化失效——已写入 supported.md 第 7 节与 README 局限。
4. **`--fail-on` 取代硬编码 high；`--exit-zero` 保留为 `none` 的别名。**
   向后兼容 0.1.x 的默认行为；CI 可按团队阈值选择。
5. **`--write-baseline` 的提示写 stderr，不污染 stdout。**
   保证 `--format json > report.json` 与写基线可同时使用。
6. **HTML 报告零依赖单文件，所有源片段/flow 转义。**
   评审友好；安全上避免扫描结果中的代码被当作 HTML 执行。
7. **`rules` 子命令复用同一加载器与校验。**
   让“规则里到底有什么”可见，且与扫描使用完全一致的合并/覆盖语义。

### 过程中的问题

- 单测夹具把未忽略的 sink 放在忽略注释的下一行，被“本行+下一行”规则正确抑制——调整夹具（插入一行间隔），不是实现缺陷；
- `render.py` 中 `return "\n".join(lines)` 出现两次导致补丁锚点不唯一，分段精确修改。

### 验证数据

- `python -m pytest`：89 passed（新增 15：抑制 9 / HTML 3 / CLI 2 / DESER 1）。
- 评测：40 用例 P/R/F1 = 1.000（新增规则未引入负例误报）。
- CLI 冒烟：`rules` text/json、`--format html`、`--write-baseline` → `--baseline` 往返（退出码 1 → 0）、`--fail-on medium` 阈值生效、内联忽略端到端。

### M8 待办

- 可选：上下文敏感 / 字段敏感、SMT 路径可行性、真实项目泛化验证；
- 抑制增强（可选）：配置化按规则/路径 glob 忽略、基线模糊匹配。

## M8 — 配置化迭代（0.3.0，2026-12-20）

### 目标与结果

补齐“把工具放进真实项目 CI”所需的项目级配置、路径排除与严重级过滤。结果：98 个测试全部通过；评测 P/R/F1 仍为 1.000；文档新增 `docs/configuration.md`。

### 决策记录

1. **配置用 `pytaint.toml` 的 `[tool.pytaint]`（兼容顶层 `[pytaint]`），而不是另起 YAML/JSON。**
   与 Python 生态（pyproject）一致；标准库 `tomllib` 在 3.11+ 可用，3.10 用 `tomli` 条件依赖兜底。
2. **配置发现只看“目标目录 → cwd”，不向上递归父目录。**
   避免在子目录扫描时意外吃到上层无关项目的配置；显式场景用 `--config`。
3. **CLI 显式参数“替换”同名配置值而非追加。**
   `--exclude` 出现即替换配置的 exclude（规则简单可预期）；规则文件同理。
4. **exclude 在索引阶段剪枝**，而不是事后过滤 finding：
   `stats.files`/函数数与真实扫描范围一致；`cfg` 子命令也能受益。
5. **`--min-severity` 过滤放在抑制之后、渲染/写基线/退出码之前。**
   顺序固定并写入文档；它与 `--fail-on` 正交：一个管“报什么”，一个管“什么级别阻断”。
6. **配置校验严格（未知键报错）**：`fail_on` 这类 snake_case 拼写错误会立即暴露，而不是静默失效。
7. **`pytaint rules` 不受配置文件影响**：规则查看命令保持显式 `--rules`，避免“看规则时被隐式配置干扰”。

### 过程中的问题

- Python 3.10 没有 `tomllib`：新增条件依赖并本地安装 `tomli`；配置模块做导入回退。
- 既有测试全部保持通过（默认参数改为 `argparse.SUPPRESS` 后由合并逻辑补默认值，行为不变）。

### 验证数据

- `python -m pytest`：98 passed（新增 9：排除 2 / 配置 6 / 严重级 1）。
- 评测：40 用例 P/R/F1 = 1.000。
- CLI 冒烟：配置自动发现（`fail-on = medium` 生效、CLI 覆盖、`--no-config`）、配置内相对路径 rules 生效、非法配置退出码 2、`--exclude` 与 `--min-severity` 生效。

### M9 待办

- 可选：上下文敏感 / 字段敏感、SMT 路径可行性；
- 抑制增强（可选）：配置化按规则/路径 glob 忽略、基线模糊匹配；
- 配置增强（可选）：多配置合并、默认输出格式。

## M9 — 方法接收者污点摘要（0.4.0，2026-12-21）

### 目标与结果

补齐“对象自身携带污点”的过程间传播：`Runner(tainted).run()` 这类经 `self.attr` 进入 sink 的流此前完全漏报。结果：101 个测试全部通过；评测 P/R/F1 = 1.000 不变。

### 决策记录

1. **接收者用独立 `receiver` 标签，不占用 `param#i` 编号。**
   位置参数下标保持不变（调用点实参与摘要索引的对应关系不被打乱），`self` 单独走 `receiver_sinks` / `return_receiver` 两条摘要通道。
2. **符号标签与具体 source 严格隔离。**
   `_is_symbolic`（`param#i` 或 `receiver`）在具体落位时全部排除——方法内未被污染的 `self` 不会产生 `Class.m#self` 这种假 finding（负例测试固化）。
3. **抽象 `_emit_callee_findings` 复用参数/接收者两类调用的落位逻辑**，避免两份 flow/hops 构造逻辑漂移。
4. **`self.inner()` 通过摘要传递组合收敛**：caller 的 receiver 标签落入 callee 的 `receiver_sinks` 时，内层 sink 位点继承给 caller 的 `receiver_sinks`；把 `self` 当实参传给 callee 也归到 caller 的接收者。
5. **接收者整体建模（不做字段敏感）**：`self.attr` 任一属性污染即 `self` 污染；与既有“容器级基础变量”口径一致，已有声明。

### 过程中的问题

- 新增的传递组合测试最初断言 flow 含 `inner`，实际 flow 只显示最外层调用点（sink 行号已正确归位到内层 `os.system`）；按“sink 行号 + 最外层调用点”修正断言，并把该口径写入 supported.md / design 11.3（非实现缺陷）。

### 验证数据

- `python -m pytest`：101 passed（新增 4：构造器→方法 sink、返回 self 属性、`self.inner()` 组合、未污染接收者负例）。
- 评测：40 用例 P/R/F1 = 1.000；pyflakes 0 告警。

### M10 待办

- 可选：上下文敏感 / 字段敏感、SMT 路径可行性、真实项目泛化验证；
- 抑制/配置增强（可选）：glob 忽略、基线模糊匹配、多配置合并。

## M10 — 全量复检 + 规则级忽略（0.5.0，2026-12-21）

### 目标与结果

先对全部代码做详细复检（覆盖率 + 跨功能探针），修复发现的问题；随后实现规则级忽略（类型 × 路径 glob）。结果：110 个测试全部通过；10/10 探针通过；评测 P/R/F1 = 1.000；行覆盖率 91%。

### 复检发现与修复

- **覆盖率**（`coverage run -m pytest`）：总 91%；`analysis/intra.py` 87%、`config.py` 77%、`report/html.py` 87%。未覆盖主要是防御分支与 CLI 错误分支。
- **探针 1（真 bug）**：`@staticmethod def run(self)` 的首参名为 `self` 时被按方法接收者播种，调用方实参被忽略 → 漏报。修复：`FunctionInfo.decorators` 含 `staticmethod` 时不按接收者处理，按普通参数参与摘要（回归测试固化）。
- **探针 2（真 bug）**：配置 `baseline = "base.json"` 且首次用 `--write-baseline base.json` 引导时，先尝试加载不存在的基线 → 退出 2。修复：基线路径与写入目标解析后相同且文件尚不存在时跳过加载（回归测试固化）。
- **探针（通过）**：接收者作为实参传给 callee、方法 kwargs 映射、`@classmethod` 参数映射、配置基线写/读往返、`--min-severity` 过滤写入基线、`cfg` 读取配置 exclude、非法配置退出 2、`--no-config`。

### 决策记录（规则级忽略）

1. **匹配键 = (漏洞类型, finding.file 的 glob)**，不引入函数名/行号；与 `exclude` 复用同一 glob 语义（fnmatch，无 `/` 按路径段）。
2. **配置用 `[[tool.pytaint.ignore]]` 表数组**（`rule`/`path`/`reason`），严格校验未知键与非空类型；`rule` 缺省 `*`。
3. **CLI `--ignore RULE:PATTERN` 出现即替换配置 ignore**（与 `--exclude`/`--rules` 的优先级约定一致）。
4. **过滤位置在基线之后、`min-severity` 之前**；`SuppressionStats.ignored` 计入“已抑制”总数与 JSON `stats.suppressed`。
5. **`reason` 仅记录不参与匹配**（与内联忽略一致）。

### 验证数据

- `python -m pytest`：110 passed（M7–M9 101 + 复检回归 2 + 忽略规则 7）。
- 评测：40 用例 P/R/F1 = 1.000；pyflakes 0 告警；9 个跨功能探针 + 复检探针全部通过。
- 覆盖率：见上（91%）。

### M11 待办

- 可选：上下文敏感 / 字段敏感、SMT 路径可行性、真实项目泛化验证；
- 抑制/配置增强（可选）：基线模糊匹配、多配置文件合并、`format` 默认值。

## 提交前核验（GitHub 发布准备，2026-12-21）

- 仓库：`main` 分支 138 个受控文件（+ `.gitattributes`）、12 个标签、尚未配置 remote。
- 卫生：全仓检索本地绝对路径 / `password` / `api_key` / `secret` 无实质命中（仅测试变量名 `token`）。
- 版本校准：`docs/CONTRIBUTING.md` 发布 tag 示例同步为 `v0.5.0`；新增 `.gitattributes`（`* text=auto eol=lf`）统一行尾。
- 验证：110 tests passed、pyflakes 0 告警、评测 P/R/F1 = 1.000、wheel `0.5.0` 含规则数据与入口点、最大受控文件 32KB。
- 提醒：提交作者为学号邮箱（`2400013117@stu.pku.edu.cn`），推送到公开仓库前如需隐藏可改用 GitHub noreply 邮箱并重写历史（尚未推送，可改）。

## M11 — 字段敏感访问路径（0.6.0，2026-12-21）

### 目标与结果

把污点事实从“变量 → 标签集合”细化为“访问路径 → 标签集合”，区分同一对象的不同属性与常量下标，消除“写一个字段、整对象（含兄弟字段）都被视为受污染”的误报。结果：122 个测试全部通过；40 用例评测 P/R/F1 仍为 1.000；pyflakes 0 告警。

### 决策记录

1. **路径键使用字符串（`x`、`x.a`、`x.a.b`、`x["k"]`、`x[0]`），不引入新的数据结构。**
   理由：`_State.vars` 仍是 dict，不动点比较、合并与传播链（`paths`）全部复用；路径前缀判断只需两条 `startswith`。
2. **读取访问路径 = 自身 ∪ 后代 ∪ 祖先直接污点。**
   读整个对象（`y = x`）必须带上字段污点；而 `x = 请求输入` 后读 `x.任意字段` 仍受污染，保持既有“容器级近似”的 soundness 方向，避免为精度引入漏报。
3. **写入访问路径 = 清除后代后强更新；重绑基础变量清除其全部字段路径。**
   `obj.cmd = "ls"` 只 kill `obj.cmd`；`obj = Holder()` 视为旧对象字段全部不可达。`del obj.cmd` 删除路径；`obj.cmd += ...` 先读取路径当前污点再并集强更新（否则会丢既有污点，已加回归测试）。
4. **动态下标（`x[i]`）读/写退回容器级近似（合并到最左侧基础变量）。**
   无执行语义时无法知道 `i` 指向哪个字段，宁误报不漏报；该口径写入 supported.md 第 7 节并有测试固化。
5. **新增 `_source_attr_taint` 沿属性/下标链识别 source 属性。**
   字段敏感读取只查路径表；`request.args["q"]`、`request.args.foo` 这类以 source 属性为根的链若不显式识别会漏报（由探针发现并加测试）。
6. **方法接收者语义不变**：`self` 的接收者标签经祖先路径作用于全部 `self.attr` 读取（M9 整体建模）；但方法内具体 source 只落在对应 `self.attr` 路径，兄弟字段不再被连带污染。
7. **基准集保持 40 用例外不变。**
   便于与 0.5.0 直接对比指标；精度提升用新增单测（12 个）和探针验证，而不是改数据集。

### 过程中的问题

- 首轮实现后先跑 12 个探针（兄弟属性隔离、常量下标隔离、强更新、重绑、整体读取、动态下标回退、source 属性下标/属性链、`self` 字段隔离、`+=`、`del`、嵌套路径），全部通过后才落测试；
- 测试初稿中一处断言误把 finding 的 `flow` 当作源码文本（`flow` 只含位点），改为按 `source_line_of` 断言行号。
- 容器字面量（`d = {"a": 污点}`）仍为基础变量级污点，读任意字段仍报——属已知保守近似，未在本轮处理，已写入 CHANGELOG/supported.md。

### 验证数据

- `python -m pytest`：122 passed（原 110 + 字段敏感 12）。
- 评测：`python benchmarks/evaluate.py --ablation --out-dir <tmp>` → 40 用例 precision=1.000 recall=1.000 f1=1.000。
- `python -m pyflakes pytaint benchmarks tests scripts`：0 告警。
- `pytaint scan examples/vuln_flask`：仍为 4 条发现（SQLI/CMDI/PATH/XSS）；版本号 `0.6.0`。

### M12 待办

- 可选：上下文敏感、SMT 路径可行性、真实项目泛化验证；
- 抑制/配置增强（可选）：基线模糊匹配、多配置文件合并、`format` 默认值；
- 可选的字段敏感延伸：容器字面量按常量键初始化时记到字段路径、下标为常量表达式的简单求值。

## M12 — 容器字面量结构与解包精度（0.7.0，2026-12-21）

### 目标与结果

先对 0.6.0 做一轮复检（138 项前的 122 测试、覆盖率、11 个对抗探针），再把 M11 的字段敏感延伸到容器字面量与解包赋值。结果：138 个测试（另 45 个 subtests）全部通过；40 用例评测 P/R/F1 = 1.000；pyflakes 0 告警；行覆盖率 91%。

### 复检发现

- **隐患（已修）**：`_const_key` 曾把负整数下标（`arr[-1]`）当作独立字段键。一旦列表字面量按 `[0]`/`[1]` 落位，`arr[-1]` 就读不到 `arr[n-1]` 的污点而漏报。现负整数下标一律按动态下标回退容器级近似（`_const_key` 仅接受字符串与非负整数）。
- **待改进精度（本轮实现）**：R1–R5、R10 探针显示元组解包、dict/list 字面量、链式赋值仍按整体污染——`a, b = "safe", q`、`d = {"safe": "ok", "cmd": q}`、`lst = ["ok", q]` 读安全字段均误报；`a, b = b, a` 因整体并集两个变量都报（应只报交换后的那个）。
- **已知局限（本轮只声明不修）**：变量别名不追踪（`alias = obj; alias.cmd = q` 不反映到 `obj.cmd`，M11 前后一致）；跨函数返回/传参不保留字段粒度；`*` 解包、非恒定键、`**` 展开退回整体。
- 其余 M11 字段敏感探针（兄弟字段隔离、强更新、重绑、del、嵌套路径、self 字段隔离、source 属性下标）全部通过，未发现回归。

### 决策记录

1. **字面量求值统一为 `(fields | None, base, union)`，落位与求值分离。**
   `_literal_fields` 只负责识别结构与逐元素求值（保留元素表达式里的 sink 检查副作用）；`_assign_value` 负责写道目标；`_evaluate_value` 提供回退用的整体并集。
2. **常量键 dict 与无 `Starred` 的 list/tuple 才结构化。**
   动态键、`**` 展开内容未知，含 `*` 的长度不固定——都返回 None 退回整体赋值（保守，允许多报）；文档同步声明。
3. **解包赋值先对右侧全部求值再写目标。**
   `a, b = b, a` 若顺序求值会读回被覆盖的值。先把每个右侧元素的求值结果（结构或污点）算完，再逐个落位；嵌套解包递归复用同一入口。
4. **右侧为变量时按常量下标字段逐元素读取。**
   `pair = ("ok", q); first, second = pair` 读取 `pair[0]`/`pair[1]`（读取包含祖先直接污点，因此非结构化变量仍有基础变量兜底）。不采用“必须右侧是字面量”的过严限制。
5. **链式赋值右侧只求值一次、结构共享给每个目标**；`AnnAssign` 与海象表达式（`:=`）走同一个结构化赋值入口，避免三处实现漂移。
6. **负整数下标按动态下标处理。**
   序列从尾部计数、字典中又是普通键，静态无法区分；宁可回到容器级近似也不制造 `arr[-1]` 漏报。
7. **基准集仍不变（40 用例）**，保持与 0.5.0/0.6.0 指标可比；精度提升由 16 个新增单测 + 复检探针验证。

### 过程中的问题

- 第一版解包逐元素赋值是“边读边写”，在 `a, b = b, a` 上会丢失污点；改为先整体求值再写（由探针 R5 发现并改为测试固化）。
- 复检探针 R7 预期写错（`extra` 是干净形参，0 发现才是对的）；改为 `{**request.args, "safe": "ok"}` 后才验证到“展开回退基础变量”的保守行为。
- 负下标问题是在设计列表字段落位时反推发现的（`_const_key` 原支持负数），属于本轮修掉的反向风险。

### 验证数据

- `python -m pytest -o addopts= -q`：138 passed, 45 subtests passed（原 122 + 字面量/解包 16）。
- `python benchmarks/evaluate.py --ablation --out-dir <tmp>`：40 用例 P/R/F1 = 1.000。
- `python -m pyflakes pytaint benchmarks tests scripts`：0 告警。
- `python -m coverage run --source=pytaint -m pytest`：行覆盖率 91%（1713 语句 / 148 未覆盖）。
- `pytaint scan examples/vuln_flask`：仍为 4 条发现（SQLI/CMDI/PATH/XSS）；`pytaint --version` → 0.7.0。
- 复检探针：R1–R11 + M1–M13 共 24 个场景全部符合预期。

### M13 待办

- 可选：上下文敏感、SMT 路径可行性、真实项目泛化验证；
- 抑制/配置增强（可选）：基线模糊匹配、多配置文件合并、`format` 默认值；
- 字段敏感延伸（可选）：跨函数返回/传参字段粒度、变量别名追踪、常量表达式下标求值。

## M13 — 真实项目泛化验证 + Web 入口覆盖扩展（0.8.0，2026-12-22）

### 目标与结果

补齐“真实开源靶场泛化验证”和“Semgrep 基线”两个评测缺口；在真实项目上发现并修复入口覆盖漏洞。结果：在 4 个公开小型 Flask 靶场上完成扫描验证（其中 vulpy 的 good 修复版 0 误报）；修复 3 类真实入口缺口（`request.get_json()` 方法调用、`request.url` 等请求属性、Flask/Django 路由路径参数）；147 个测试（另 45 个 subtests）全部通过；40 用例评测 P/R/F1 = 1.000。

### 真实项目验证数据

| 项目 | 文件/函数/路由 | 发现数 | 结果说明 |
| --- | --- | --- | --- |
| `we45/Vulnerable-Flask-App`（master，3 个 .py） | 3 / 19 / 11 | 2 | SQLI `app.py:265`（`db.engine.execute`，`request.json → %` 拼接）；XSS `app.py:114`（`render_template_string`，`request.url → %` 模板） |
| `fportantier/vulpy` `bad/`（18 个 .py） | 18 / 41 / 16 | 7 | 全部为 `libuser.py` 的 SQLI（12/25/53 行）：`request.form.get` 6 条 + `request.get_json → keygen → login` 1 条 |
| `fportantier/vulpy` `good/`（修复版，17 个 .py） | 17 / 45 / 19 | 0 | 与 bad 对照：修复版没有误报 |
| `JasonHinds13/hackable`（1 个 .py） | 1 / 10 / 6 | 2 | SQLI `main.py:25`（`request.json`）、`main.py:56`（路由参数 `<item>`） |
| `lokori/flask-vuln`（master，1 个 .py） | 0 / 0 / 0 | 0 | Python 2 语法（`print name, attrs`）→ 记为 1 条解析错误，不中断扫描 |

说明：验证前人工阅读源码确认上述命中位置均为项目 README/代码中的真实漏洞（如 vulpy bad 的 `libuser.login` 用 `.format` 拼 SQL、hackable 的 `'%s' % item`）；`vulpy/good` 的 0 发现是误报对照。数据集为外部公开项目，仅用于泛化验证，不参与调参。

### 决策记录

1. **先跑真实项目，再按发现的缺口扩展入口。** 在 M13 之前跑 we45/vulpy/hackable，观察到 3 个覆盖缺口（见下），因此本轮把“规则 source 扩展”和“路由参数 source”作为 M13 的实现内容，而不是拍脑袋加规则。
2. **source 规则支持 `match: call`。** `request.get_json()` 这类直接方法调用不是属性读取，也不是 source 容器上的方法（`request.args.get`）；在 `RuleSet` 增加 `source_calls`，`is_source_call = 命中 source_calls 后缀 或 前缀是 source 属性`；`pytaint rules` 输出同步。
3. **请求属性按需补齐，不扩大为“所有请求属性”。** 新增 `request.url/path/full_path/query_string`（we45 的 `% request.url` 模板注入需要）、Django `request.FILES`、`request.get_full_path()`；其余未列出的 API 仍按 supported.md “未列出即不支持”。
4. **路由路径参数作为 source 单独播种。** `parser.route_param_names` 解析 `<name>`、`<int:name>`、`<any(a,b):name>`、Django `(?P<name>...)`；`int/float/uuid/any` 转换器约束取值，不播种（避免对 `app.route("/item/<int:id>")` 产生无意义误报）；`<dynamic>` 占位不产生参数。
5. **路由匹配不引入新解析器。** Flask 用（文件, 视图 qualname）精确匹配已有 `RouteInfo`；Django 用 `view` 字符串名字末段匹配（不解析 `include()`，沿用 M4 口径）；匹配按 `id(cfg)` 索引，不破坏既有按 qualname 的摘要字典。
6. **路由标签与符号参数标签并集播种。** 路由参数既有具体 source 标签（报告用 `request.view_args.<name>`）又保留 `param#i` 符号标签（过程间摘要继续可用）；`test_route_param_flows_through_internal_call` 固化。
7. **真实项目验证只作为泛化证据，不纳入 40 用例指标。** 保持与 0.5.0–0.7.0 的可比性；自建集评估结论与真实项目观察分开陈述（`docs/evaluation.md` 第 4/6 节）。
8. **Python 2 项目不强行支持。** `lokori/flask-vuln` 记为解析错误是预期行为，作为“语法错误不中断扫描”的真实验证；不增加 Py2 解析器。

### 过程中的问题

- 本机未装 Semgrep 导致 0.1.0 起基线表缺项；本轮 `pip install semgrep`（1.190.0，有 win_amd64 wheel）成功，首次运行需联网拉 `p/security-audit` 规则且较慢。
- 候选靶场 `guiadeappsec/vuln-flask-web-app` 含 Windows 非法文件名（` & touch hacked.txt & `）导致 checkout 失败，放弃；`OWASP/www-project-vulnerable-flask-app` 无可扫描 Python 文件，放弃。
- vulpy 的 `libposts.post` 使用参数化查询（`?` 占位）未报 SQLI，`get_posts` 同理——与参数化查询负例口径一致。

### 验证数据

- `python -m pytest -o addopts= -q`：147 passed, 45 subtests passed（原 138 + M13 新增 9：入口 7、规则加载 2）。
- `python -m pyflakes pytaint benchmarks tests scripts`：0 告警。
- `python benchmarks/evaluate.py --ablation --out-dir <tmp>`：40 用例 P/R/F1 = 1.000（入口扩展未引入负例误报）。
- Semgrep 1.190.0 基线（case 级，`p/security-audit`）：9 TP / 2 FP / 19 FN，P=0.818 / R=0.321；Bandit 维持 21/6/7（P=0.778/R=0.750）；结果写入 `benchmarks/results`。
- 真实项目扫描：见上表（`pytaint scan <dir> --format json --exit-zero`，单项目 0.2–0.5s）。
- `pytaint rules --format json` 含 `source_calls`；`pytaint --version` → 0.8.0。

### M14 待办

- 可选：上下文敏感、SMT 路径可行性、更多真实项目/框架覆盖（如 Django 视图参数完善、Flask `request.get_form` 等）；
- 抑制/配置增强（可选）：基线模糊匹配、多配置文件合并、`format` 默认值；
- 字段敏感延伸（可选）：跨函数返回/传参字段粒度、变量别名追踪、常量表达式下标求值。

## M14 — 局限修复（0.9.0，2026-12-22）

### 目标与结果

针对 `docs/supported.md` 第 7 节列出的四项已知局限做修复：同名调用共享摘要、星号解包退回整体、基线行号漂移失效、安全内置调用仍传播污点。结果：153 个测试（另 45 个 subtests）全部通过；40 用例评测 P/R/F1 = 1.000；pyflakes 0 告警。

### 决策记录

1. **同名调用按作用域收窄候选，且不改调用索引结构。**
   `_resolve_internal_candidates` 在原有 `leaf -> [FunctionCFG]` 索引上过滤：`self/cls.method()` 优先当前类（qualname 前缀）；裸名 `f()` 优先同文件；过滤为空则退回全部同名候选。这样不引入类型推断，拦截类内同名方法误继承 sink 的典型误报；`obj.method()`（普通变量接收者）仍保守合并。
2. **星号解包只在“目标恰一个 `*` + 右侧无 `*` 字面量序列 + 长度足够”时逐元素。**
   前缀按位置、后缀按位置、星号目标取剩余元素并集；先整体求值再落位，保持赋值语义。含 `*` 的右侧、非等长、变量右侧星号解包仍整体赋值（保守）。
3. **基线精确键与模糊键并存，不改变 `baseline_key` 格式。**
   `load_baseline` 同时收集 `文件|行|类型|sink|source_kind` 与 `文件|类型|sink|source_kind` 两类键；`filter_findings` 精确键未命中时用模糊键。保留既有 `baseline_key` 稳定性测试；副作用（同文件同类型同 sink 同 source 其它行也会被抑制）写入 supported.md。
4. **安全内置调用加入默认 sanitizer，而不是在分析器里硬编码名字。**
   `len`/`bool`/`isinstance`/`issubclass`/`hash`/`id`/`type`/`callable`/`hasattr`/`any`/`all` 放 `flask.yaml` 的 sanitizers（默认规则集合并加载）；理由：返回长度/布尔/类型等非字符串值，是“任意调用保守传播”的例外；代价仍是按调用名末段匹配，写入 design 17.4。
5. **旧边界测试按预期翻转。**
   `test_starred_unpack_keeps_conservative_union` 改为 `test_starred_unpack_literal_is_element_wise` 并断言 0 发现；不新增对文档化局限“锁死误报”的测试外，其余均以正向行为固化。

### 过程中的问题

- 旧用例 `test_starred_unpack_keeps_conservative_union` 在实现后失败（预期翻转），更新断言与名称。
- 基线模糊键会让同文件不同行的同类发现同样被抑制——作为有意取舍写入文档，并由 `test_baseline_fuzzy_requires_same_sink_and_type` 约束模糊键必须同 sink 同类型。

### 验证数据

- `python -m pytest -o addopts= -q`：153 passed, 45 subtests passed（原 147 + 新增 6：作用域 1、星号解包 3、基线 2）。
- `python -m pyflakes pytaint benchmarks tests scripts`：0 告警。
- `python benchmarks/evaluate.py --ablation --out-dir <tmp>`：40 用例 P/R/F1 = 1.000。
- `pytaint --version` → 0.9.0。

### M15 待办

- 可选：上下文敏感、SMT 路径可行性、更多真实项目/框架覆盖；
- 抑制/配置增强（可选）：多配置文件合并、`format` 默认值；
- 字段敏感延伸（可选）：跨函数返回/传参字段粒度、变量别名追踪、常量表达式下标求值、按类型解析 `obj.method()`。
