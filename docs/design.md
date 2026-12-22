# 设计文档

说明 PyTaint 的整体架构、各层职责与关键算法。随里程碑推进逐步充实；每个新算法进入本文件时，需给出输入输出、复杂度，以及与数据流分析概念的对应关系。

## 1. 总体流水线

```
源码目录
  → [M0] 前端：ast 解析 + 模块/函数/路由索引（ProjectIndex）
  → [M1] CFG：函数内基本块与控制流边
  → [M2] 过程内污点数据流：前向 may 分析，worklist 求不动点
  → [M3] 过程间：调用图 + 函数摘要（进阶：IFDS/CFL 可达性）
  → [M4] Web 语义：Flask/Django source / sink / sanitizer 规则（YAML）
  → [M4] 报告：路径回溯 + text/json/sarif
```

## 2. 分层职责

| 层 | 模块 | 职责 | 不允许做的事 |
| --- | --- | --- | --- |
| 前端 | `pytaint/frontend/` | 解析源码、建索引、（M1）建 CFG | 不含任何污点语义 |
| 分析 | `pytaint/analysis/` | 格、数据流、摘要、调用图 | 不直接读文件系统 |
| 语义 | `pytaint/models/` | source/sink/sanitizer 规则匹配 | 不做图算法 |
| 报告 | `pytaint/report/` | 渲染输出 | 不做判定逻辑 |

分层原则：上层只依赖下层的稳定接口；污点语义集中在 `analysis` 与 `models`，前端对“污点”一无所知。

## 3. 已实现（M0）

### 3.1 AST 索引（`frontend/parser.py`）

- 输入：目录或单个 `.py` 文件；输出：`ProjectIndex`（模块 → 函数 / 类 / 路由）。
- 路由识别：装饰器末段属于 `{route, get, post, put, delete, patch}` 且第一个位置参数为字符串常量；否则记 `<dynamic>`。
- 容错：`SyntaxError` / 编码错误 / IO 错误计入 `errors`，不中断整体扫描。
- 复杂度：O(文件数 × 文件大小)；内存与 AST 同阶。
- 已知限制：只索引顶层函数与类方法；嵌套函数、动态导入不进索引。

### 3.2 CLI 与报告（`cli.py`、`report/render.py`）

- `scan` 子命令；`--format text|json`；路径不存在返回 2。
- JSON 结构：`tool / target / stats / routes / findings / analysis / errors`，`findings` 与 `analysis` 字段自 M0 起固定存在，后续里程碑只填充不搬家，保证脚本兼容。

## 4. 已实现：函数级 CFG（M1）

### 4.1 数据结构（`frontend/cfg.py`）

- `Block`：`id` / `label` / `stmts`（AST 语句列表），`lines` 给出语句行号区间；
- `Edge(src, dst, kind)`，九类边语义：

| kind | 含义 |
| --- | --- |
| `fall` | 顺序执行 |
| `true` / `false` | if / while / for 的分支两侧 |
| `back` | 循环体末尾回到循环头 |
| `continue` / `break` | 循环跳转 |
| `except` | try 体区域到 handler 的异常边 |
| `return` / `raise` | 离开函数（汇入虚拟出口块） |

- `FunctionCFG`：`entry`（固定 0）、`exit`（虚拟出口块）、`unreachable`（从 entry BFS 不可达的块集合），并提供 `successors/predecessors` 查询。

### 4.2 构建算法

递归下降的结构化构建：维护“开放前沿” `frontier = [(block, 出边语义)]`，逐语句消费前沿、产生新前沿。

- 每条简单语句独立成块；`return/raise/break/continue` 是终止块，不再向下直通；
- `if`：条件块出 `true`/`false` 两边；无 `else` 时引入空 else 块承载 `false` 边，保持 join 处理统一；
- `while`/`for`：头块携带循环语句，体末尾对头块连 `back` 边；`continue` 直接连头块；`break` 记入循环上下文，循环结束后作为挂起跳转连接到循环后的第一个块（正确跳过 `else` 子句）；
- `try/except/else/finally`：异常边以块为粒度从 try 体区域指向第一个 handler；handler 间以 `fall` 链接（类型不匹配时落到下一个）；`finally` 在正常路径汇合点之后；未匹配任何 handler 的异常经 `finally`（或 handler 链尾）连到虚拟出口，边语义为 `raise`；
- 不可达块：从 entry BFS 求可达集，差集标记，DOT 中以虚线呈现。

复杂度：O(语句数 + 边数)，每个语句/边各处理一次。

### 4.3 与数据流分析概念的对应

- CFG 是数据流分析中到达定值等分析的底层表示；M2 的污点传播将在同一表示上以 worklist 求不动点。
- `true/false` 边对应分支谓词，是 M2“路径不可行即不传播”和 M4 路径回溯的结构基础。

### 4.4 有意的近似（与 devlog 决策一致）

- `with`、`match`、嵌套函数/类定义按普通语句处理，内部结构不展开；
- `return`/`break` 与 `finally` 的交互按顺序路径近似，不重建“跳过 finally”的精确语义；
- `and`/`or` 短路不拆分为独立节点：条件整体作为块谓词，短路语义放到 M2 的路径条件（守卫合取）中处理。

## 5. 已实现：过程内污点分析（M2）

### 5.1 抽象域与格（`analysis/lattice.py`）

- `TaintLabel(site, kind)`：一个污点源实例，`site` 是 source 位置（文件:行），`kind` 是 source 类别（如 `request.args.get`）；
- 每个变量映射到一个标签集合；序关系为子集包含，`⊔` 为集合并，`EMPTY_TAINT` 为最小元；
- 这是数据流分析框架中“抽象域 + ⊔ + 传递函数”三要素的直接落地。

### 5.2 事实与传递函数（`analysis/intra.py`）

- 事实 `_State`：`vars[var] = 标签集合`，附 best-effort 的 `sites[var][label] = 最近写入位置`（first-wins 合并，保证不动点终止）；
- 求解：以 M1 的 CFG 为骨架，worklist 从 entry 出发迭代到 `vars` 不再变化；`return/raise` 边不向外传播事实；
- 传递规则：
  - 简单变量赋值是强更新（净化赋值 kill 污点）；属性/常量下标按访问路径强更新（M11，见第 14 节）；容器字面量与等长解包按字段/元素落位（M12，见第 15 节）；动态下标写入合并到最左侧基础变量（容器级保守近似）；
  - 表达式污点递归求值：拼接/`%`/f-string/`.format`（经 BinOp/JoinedStr 子节点并集）、容器元素、下标读取；
  - source：`request.args/form/...` 属性读取与 `request.args.get(...)` 调用产生新标签；
  - 净化函数（`escape/int/shlex.quote/...`）调用返回干净值；其余调用把“接收者 + 实参”的污点并集传给返回值（保守，`len(x)` 亦可能污染，已声明为误报来源）；
  - `for` 头块对迭代变量赋值：经回边自然处理循环内累积污点。

### 5.3 sink 判定与敏感参数（`models/builtin.py`）

- sink 匹配两级语义：含 `.` 的模式按限定名匹配（`os.system`、`subprocess.run`）；不含 `.` 的模式按调用名末段匹配（任意接收者的 `.execute/.open`）；
- 每个 sink 声明敏感参数位置：`execute` 只看第 0 个参数（SQL 字符串），因此参数化查询天然是负例，不需要额外规则；
- 命中即生成 `Finding`（文件、行、实际调用点分名、漏洞类型、严重级、CWE、source 位置与 flow 摘要）；去重键为 (文件, sink 行号, sink, source)。

### 5.4 与数据流分析概念的对应

- 到达定值框架：变量 → 污点集合替换“到达定义集合”，传递函数为“并 + kill（净化/强更新）”，worklist 不动点与合流性质同到达定值分析；
- may 分析的安全性：漏报方向受控（源全覆盖、传播保守），误报方向由 sink 参数位置与净化规则压缩。

### 5.5 已知近似（与 devlog 决策一致）

- 过程间不传播（M3 接入函数摘要后解决）；
- `from os import system` 等 import 别名不解析；链式调用接收者（`conn.cursor().execute`）不解析；
- 任意调用的返回值保守携带实参污点，`.execute/.open` 方法名匹配可能误报（如 `ThreadPoolExecutor.execute`）；
- 路径重建目前是“source → 最近写入位 → sink”，完整 hop 链与路径可行性判定分别留待 M3/M4。

## 6. 已实现：过程间摘要（M3）

### 6.1 摘要与调用解析（`analysis/summary.py`）

- 调用索引：项目内函数按“名字末段”建立 `leaf -> [FunctionCFG]` 映射；无类型信息，`self.method()` 等方法调用同样按名匹配，同名候选取摘要并集；
- 函数摘要三要素：
  - `return_params`：哪些位置参数的污点能到达返回值；
  - `return_concrete`：函数内部真实 source 的污点能到达返回值；
  - `param_sinks`：哪些位置参数的污点能到达内部 sink（`SinkSite` 含文件/行/调用点分名/漏洞类型/严重级/CWE）；
- 参数以符号标签 `param#i` 表示（方法跳过 self/cls）；kwargs 到内部调用的映射不支持（已用测试固化为已知局限）。

### 6.2 求解流程（`analysis/intra.py`）

- `analyze_project`：先整项目迭代求摘要不动点（任一函数摘要变化即重算全部函数），收敛后做一次 `collect=True` 的最终遍收集 findings；
- 过程间传播：内部调用的返回值污点 = 实参中落在 `return_params` 的标签 ∪ `return_concrete`；实参污点命中 `param_sinks` 时，发现归位到 callee 内 sink 行，flow 记录“source -> 调用点(callee) -> sink 行”；
- 摘要传递组合：callee 的 `param_sinks` 继承给 caller 的对应参数，使两跳及以上的链（`handle -> middle -> run`）收敛；
- 中间迭代的 findings 丢弃，只有最终遍产出，避免摘要未收敛时的重复报告。

### 6.3 import 别名与链式调用

- parser 收集模块级 import 绑定（别名 → 完整点分名），函数内 import 在分析时动态并入；
- 匹配用解析后的名字（`from os import system as cmd` 命中 `os.system`），污点标签的 kind 保留用户书写形式（显示友好）；
- 点分名缺失的链式调用（`get_conn().cursor().execute`）按属性名末段匹配 sink；
- sink 名优先报告解析后的完整点分名（如 `flask.render_template_string`），便于定位真实来源。

### 6.4 与数据流分析概念的对应

- 函数摘要是“过程间分析的传递函数组合”的可计算近似；上下文不敏感对应 0-CFA 风格的调用点合并，上下文敏感（k-CFA/对象敏感）留作后续开关。

## 7. 已实现：规则、路由与报告工程化（M4）

### 7.1 规则外置（`models/rules.py` + `pytaint/data/rules/*.yaml`）

- 默认规则随包分发（`pytaint/data/rules/flask.yaml`、`django.yaml`），通过 `importlib.resources` 读取，安装后仍可用；
- `--rules FILE` 在默认规则基础上扩展（同名 sink 覆盖），用户文件只需写增量；
- 加载时严格校验：`version: 1`、sink 必须有合法 `severity` 与 `cwe`、`positions` 必须是非负整数列表、`match` 只能是 `attr`（sources）或 `call`（sinks/sanitizers）；非法规则直接报错而不是静默忽略；
- 匹配语义与 M2/M3 一致：含 `.` 按限定名匹配，不含 `.` 按调用名末段匹配。

### 7.2 Django 路由（`frontend/parser.py`）

- 解析模块级 `urlpatterns = [path("x/", view), re_path(...), url(...)]`，提取路径常量与视图引用，`RouteInfo.framework="django"`；
- Django 的 source（`request.GET/POST/body/META`）与 `mark_safe`（XSS）已进入默认规则集。

### 7.3 完整 hop 链（`analysis/intra.py`）

- 事实从“变量 → 标签”扩展为“标签 → 传播链”：每次赋值把当前位点追加到链上，保序去重、封顶 8 跳；
- 报告同时给出 `flow`（人类可读，含 source kind 与 sink 名）与 `hops`（纯位点序列，供 SARIF codeFlows 使用）；
- 过程间发现把“调用点”插入链中：`source -> ... -> 调用点(callee) -> callee 内 sink`。

### 7.4 SARIF（`report/sarif.py`）

- SARIF 2.1.0：`rules` 按漏洞类型去重，`level` 映射 high→error / medium→warning / low→note；
- 每条 result 带 `physicalLocation`（Windows 路径归一化为 `/`）与 `properties`（severity/cwe/source/sink）；
- `hops` 映射为 `codeFlows.threadFlows.locations`，可直接在 GitHub Code Scanning 中展示传播链。

## 8. 规划中的工作（M6）

- M5 已完成：40 用例评测、消融与 Bandit 对比，见 `docs/evaluation.md`；
- M6 发布：README 收尾、版本号与 release tag、公开仓库检查；
- 可选增量（未排期）：路径可行性（SMT）、上下文敏感开关（字段敏感访问路径已在 M11 完成，见第 14 节）。

## 9. 已实现：抑制、门禁与多格式输出（M7）

### 9.1 抑制流水线（`report/suppress.py`）

分析与渲染之间增加一层后过滤，分析核心不感知抑制语义：

```
analyze_project → filter_findings（内联忽略 → 基线） → 渲染（text/json/sarif/html） → 退出码
```

- 内联忽略：`# pytaint: ignore`（全部类型）、`# pytaint: ignore[SQLI,CMDI]`（按类型）、`-- 理由`（仅记录）；作用于注释所在行与下一行；
- 基线：`--write-baseline FILE` 写出当前（已应用内联忽略的）发现，`--baseline FILE` 读取并抑制匹配项；
- 基线键 = `文件|行|类型|sink|source_kind`（人工可读、diff 友好，代价是行号变化失效）；
- 三种报告与退出码使用同一份过滤后的 findings；`SuppressionStats` 分别统计 inline / baseline。

### 9.2 退出码阈值（CLI）

- `--fail-on high|medium|low|none`（默认 high）：任一发现达到阈值即返回 1；`--exit-zero` 等价 `none`；
- 与旧行为兼容：默认 high 时行为与 0.1.x 一致。

### 9.3 HTML 报告（`report/html.py`）

- 单文件、零依赖（内嵌 CSS）；表格列：级别徽标 / 类型+CWE / 位置+sink / flow+代码片段；
- 代码片段取 sink 行上下各一行并高亮命中行；所有内容经 `html.escape`（测试覆盖 `<b>` 与 `&lt;`）。

### 9.4 规则查看与规则扩展

- `pytaint rules` 复用同一加载器与校验，输出 sources / sinks（类型、级别、CWE、敏感参数位置）/ sanitizers；
- 默认规则新增收序列化 sink（DESER / CWE-502）与 `request.data`。

## 10. 已实现：配置化与路径/级别过滤（M8）

### 10.1 配置文件（`pytaint/config.py`）

- `pytaint.toml` 的 `[tool.pytaint]`（兼容顶层 `[pytaint]`）：`exclude`、`rules`、`baseline`、`fail-on`、`min-severity`；
- 发现顺序：目标目录 → 当前工作目录；`--config FILE` 显式指定，`--no-config` 关闭；
- 相对路径（`rules` / `baseline`）相对配置文件所在目录解析；CLI 显式参数替换同名配置值；
- 严格校验：未知键 / 非法枚举 / 类型错误 → 退出码 2；Python 3.11+ 用 `tomllib`，3.10 回退 `tomli`（条件依赖）。

### 10.2 路径排除（`frontend/parser.py` + `--exclude`）

- `scan_path(root, exclude=[...])`：遍历时先剪枝命中的目录，再过滤文件；模式为 fnmatch（`tests/*`），无 `/` 的模式按路径段匹配（`venv`、`tests`）；
- 排除发生在索引阶段，直接影响文件数、函数数与题述（`stats.files`）；`cfg` 子命令同样支持。

### 10.3 严重级过滤（`--min-severity`）

- 在抑制之后、渲染 / `--write-baseline` / 退出码之前过滤低于下限的发现（默认 `low` = 不过滤）；
- 与 `--fail-on` 正交：一个决定“报什么”，一个决定“什么级别阻断”。

## 11. 已实现：方法接收者（self）污点摘要（M9）

### 11.1 符号标签与摘要字段

- 方法（qualname 含 `.`）的首个 `self`/`cls` 参数在入口块播种为 `TaintLabel(kind="receiver")`；位置参数仍按 `param#i` 编号（不因接收者偏移）；
- `FuncSummary` 新增 `receiver_sinks`（接收者污点可达的内部 sink 位点）与 `return_receiver`（接收者污点可达返回值）；
- 符号标签（`param#i` / `receiver`）与具体 source 严格隔离：报告/摘要落位只对具体标签，或做符号间的组合传播。

### 11.2 调用点传播

- `obj.m(...)`：取 `obj` 的污点作为 `receiver_taint`；
- `return_receiver` 为真 → 调用结果携带 `receiver_taint`；
- `receiver_sinks` 非空且 `receiver_taint` 含具体标签 → 发现归位到 callee 内 sink 行（flow 记录 source → … → 调用点 `m` → sink）；
- 若 `receiver_taint` 是 caller 自己的 receiver 标签（`self.inner()`）→ 把内层 `receiver_sinks` 继承给 caller 的 `receiver_sinks`；若把 `self` 作为实参传入 callee → callee 对应参数的 `param_sinks` 归因到 caller 的 `receiver_sinks`。

### 11.3 建模口径

- 接收者按整体建模：接收者标签经祖先路径作用于全部 `self.attr` 读取；方法内具体 source 落入 `self.cmd` 路径后不再连带污染 `self.safe`（M11 字段敏感，见第 14 节）；
- 多级接收者链的 flow 只展示最外层调用点；sink 行号仍归位到内层 sink。

## 12. 已实现：规则级忽略（M10）

### 12.1 语义与入口

- `IgnoreRule(rule, path, reason)`：`rule` 为漏洞类型（大写，`*` 表示全部）+ `path` 为相对扫描根目录的 glob（与 `exclude` 同一匹配语义：fnmatch，无 `/` 模式按路径段）；
- 入口：`pytaint.toml` 的 `[[tool.pytaint.ignore]]` 表数组；CLI `--ignore RULE:PATTERN`（可重复，出现时替换配置）；
- 校验：`rule`/`path` 非空字符串、`reason` 为字符串、未知键报错（退出码 2）。

### 12.2 过滤位置与统计

- 在抑制流水线中紧随基线之后、`min-severity` 之前（顺序见 `docs/configuration.md`）；
- `SuppressionStats` 增加 `ignored` 计数，文本/HTML 的“已抑制 N 条”与 JSON `stats.suppressed` 包含规则忽略。

### 12.3 同一轮复检修复

- `@staticmethod` 首参名为 `self/cls` 时不再按接收者建模（按普通位置参数，`FunctionInfo.decorators` 判定）；
- 配置 `baseline` 指向尚不存在的文件且本次 `--write-baseline` 目标相同时，跳过加载、引导创建（避免首次写基线失败）。

## 13. 规划中的工作（M15+）

- 可选增量：上下文敏感、SMT 路径可行性、更多真实项目/框架泛化验证；
- 抑制/配置增强（可选）：多配置文件合并、`format` 默认值；
- 字段敏感延伸（可选）：跨函数返回/传参字段粒度、变量别名追踪、常量表达式下标求值、按类型解析 `obj.method()`。

## 14. 已实现：字段敏感访问路径（M11）

### 14.1 抽象域扩展

- 事实 `_State.vars` 的键从“变量名”扩展为“访问路径”：`x`、`x.a`、`x.a.b`、`x["k"]`、`x[0]`（属性与常量下标任意嵌套）；动态下标表达式无法静态定名，不产生路径；
- 路径前缀关系：`p` 是 `key` 的前缀当且仅当 `key == p` 或 `key` 以 `p.` / `p[` 开头（同路径或祖先/后代）；
- 读取 `read_path(p)` = `p` 自身 ∪ 后代（读整个对象包含字段污点）∪ 祖先的直接污点（容器级兜底：`x = 请求输入` 后读 `x.任意字段` 仍受污染）；
- 写入 `write_path(p, T)` = 删除 `p` 的全部后代路径后强更新 `p`（`T` 为空即 kill）；兄弟路径与祖先直接污点保留；
- `write_path(base, T)` 用于变量重绑：旧对象的字段路径全部清除；`delete_path` 用于 `del`。

### 14.2 传递规则

- 属性读取 `obj.a`：`_source_attr_taint` 沿属性/下标链识别 source 属性（`request.args["q"]`、`request.args.foo` 等不因字段敏感而丢失 source），再并上 `read_path("obj.a")`；
- 常量下标读取 `data["k"]`：`read_path('data["k"]')` ∪ 下标表达式污点 ∪ 根上 source 属性标签；
- 动态下标读取 `data[i]`：退回 `_expr_taint(data)`（整个基础变量）∪ 下标表达式污点；
- 写入目标为 Attribute / 常量下标：`write_path(路径, T)`；动态下标写入退回“合并到最左侧基础变量”；
- `AugAssign` 对路径读取当前值后与右侧污点并集再强更新（`obj.cmd += ...` 不丢既有污点）；
- 接收者 `self` 以 `self` 路径播种：读 `self.attr` 时经祖先路径包含接收者标签，仍保持 M9 的整体接收者语义；方法内具体 source 只落在对应 `self.attr` 路径。

### 14.3 与数据流分析概念的对应

- 这是“存储位置（存取路径）细化”的标准精度提升：把每个基础变量拆成一组访问路径格，每个路径仍是标签幂集格，传递函数按路径强更新/弱更新，worklist 不动点结构不变；
- 强更新 + 路径前缀清除对应到达定值分析中的“赋值 kill 同一存储位置及其子位置”，动态下标退回弱更新（合并）以保持 may 分析的 soundness 方向。

## 15. 已实现：容器字面量结构与解包精度（M12）

### 15.1 结构化求值与落位

- `_literal_fields(expr)`：常量键 `dict` 与不含 `Starred` 的 `list`/`tuple` 字面量 → `(后缀 → 污点字典, 基础变量兜底污点)`；嵌套字面量递归展开（`{"inner": {"cmd": q}}` → `["inner"]["cmd"]`）；
- 动态键、`**` 展开、含 `Starred` 的字面量返回 `None`：调用方退回 `_expr_taint` 的整体并集（保守）；
- `_evaluate_value(value)`：统一返回 `(fields 或 None, base, union)`——先对右侧整体求值（保留 sink 检查等副作用），再交给 `_assign_value` 落位；
- 落位：目标可定名为访问路径且值有结构时，先 `_store_path(target, base)` 清除旧字段，再把每个非空字段写到 `target + 后缀`；否则退回 `_assign_target(target, union)`。

### 15.2 解包与赋值入口

- 等长且两侧均无 `Starred` 的元组/列表解包：先对所有右侧元素求值，再逐元素落位——保证 `a, b = b, a` 的交换语义（先写目标会读回被覆盖的值）；
- 右侧为访问路径变量（`pair = ("ok", q); a, b = pair`）：按 `read_path(f"{path}[{i}]")` 逐元素读取；读取包含祖先直接污点，因此非结构化变量退回基础变量污点；
- `Assign` 链式赋值（`a = b = {"cmd": q}`）右侧只求值一次、结构共享给每个目标；`AnnAssign` 与 `NamedExpr` 同样走结构化赋值入口；
- 负整数下标不产生访问路径（`_const_key` 仅接受字符串与非负整数），按动态下标回退，避免序列尾部计数被误当独立字段而漏报。

### 15.3 与数据流分析概念的对应

- 继续细化抽象域：把“聚合值的构造”视为多个存储位置的同时定义，对应到达定值分析里对聚合/结构体字段的逐字段定义与 kill；
- 解包赋值“右侧先全部求值再写目标”对应赋值语句的求值顺序（值语义），不是实现细节而是正确性前提。

## 16. 已实现：Web 入口覆盖扩展与真实项目验证（M13）

### 16.1 source 规则支持 call 型

- `RuleSet` 新增 `source_calls`（`match: call` 的 source）；`is_source_call(dotted)` = 命中 `source_calls`（点分后缀匹配）或“前缀为 source 属性”（`request.args.get` 这类容器方法调用，兼容 M2 语义）；
- 默认规则新增：`request.url`、`request.path`、`request.full_path`、`request.query_string`（attr）；`request.get_json`、`request.get_data`（call）；Django `request.FILES`（attr）、`request.get_full_path`（call）；
- `pytaint rules` 文本/JSON 输出新增 `source_calls` 列表，加载器对 source 的 `match` 严格校验（仅 `attr` / `call`，缺省 `attr`）。

### 16.2 路由路径参数作为 source

- `frontend/parser.py` 新增 `route_param_names(path)`：解析 `<name>`、`<int:name>`、`<any(a,b):name>`、Django `(?P<name>...)`；`<dynamic>` 占位不产生参数；`int`/`float`/`uuid`/`any` 转换器把取值约束为数字/UUID/固定候选，不播种为字符串污点源；
- `analysis/intra.py` 的 `_route_param_sources(index, cfgs)`：Flask 路由按（文件, 视图 qualname）匹配函数；Django 按 `view` 字符串名字末段匹配（不解析 `include()`）；为每个路由参数生成具体标签 `TaintLabel(site=路由文件:行, kind="request.view_args.<name>")`；
- `_param_seed_state(cfg, route_params)` 将路由标签与符号参数标签（`param#i`）并集播种：函数内直达 sink 会产出具发现，经项目内调用也会按摘要传播，同时不破坏原有参数摘要语义。

### 16.3 真实项目泛化验证

在 4 个公开小型 Flask 靶场（及 1 个 Python 2 样本）上运行 `pytaint scan`，结果见 `docs/evaluation.md` 第 6 节：`vulpy/good`（修复版）0 误报、`vulpy/bad` 7 条 SQLI、`we45` 2 条（SQLI + 页面模板注入）、`hackable` 2 条 SQLI；Python 2 样本按预期记为解析错误。泛化验证暴露并修复的覆盖缺口：`request.get_json()` 方法调用 source、`request.url` 属性 source、路由路径参数 source。

## 17. 已实现：局限修复（M14）

### 17.1 同名调用作用域解析

- `_resolve_internal_candidates(func, leaf, ctx)`：`self.method()` / `cls.method()` 优先当前类（`qualname` 前缀）内的方法；裸名 `f()` 优先同文件内的函数；无类内/同文件候选时退回按名字末段合并的全部候选；
- 目的：同一项目里不同类有同名方法时，`self.helper()` 不再错误继承其它类同名方法的 sink；
- 边界：接收者为普通变量（`obj.method()`）时无类型信息，仍按名字末段合并全部候选（已写入 `docs/supported.md` 第 7 节）。

### 17.2 星号解包逐元素落位

- `_assign_expression` 处理目标恰有一个 `*`、右侧为不含 `*` 的字面量序列且长度足够的情形：右侧先全部求值，再按前缀位置 / 星号目标（剩余元素并集）/ 后缀位置落位（如 `first, *rest = ("ok", q)`、`*head, last = (q, "ok")`）；
- 含 `*` 的右侧字面量、非等长解包、对变量右侧的星号解包仍退回整体赋值（保守）。

### 17.3 基线模糊匹配

- `baseline_fuzzy_key` = `文件|类型|sink|source_kind`（忽略行号）；`load_baseline` 同时记录精确键与模糊键；`filter_findings` 精确键未命中时按模糊键匹配；
- 目的：`--write-baseline` 生成基线后，源文件插入空行导致行号漂移时条目不再全部失效；
- 代价：同一文件里同类型、同 sink、同 source_kind 的其它行发现也会被一条基线条目抑制（已在 supported.md 声明）。

### 17.4 安全内置调用不传播污点

- 默认 sanitizer 新增 `len`、`bool`、`isinstance`、`issubclass`、`hash`、`id`、`type`、`callable`、`hasattr`、`any`、`all`；
- 理由：这些调用返回长度/布尔/类型等非字符串结果，不受输入内容直接控制，作为“任意调用返回值保守携带实参污点”的例外；
- 边界：仍按调用名末段匹配（用户自定义同名函数会被同样视作不传播，属已知方法名匹配风险）。
