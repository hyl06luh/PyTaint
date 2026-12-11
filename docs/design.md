# 设计文档

说明 PyTaint 的整体架构、各层职责与关键算法。随里程碑推进逐步充实；每个新算法进入本文件时，需给出输入输出、复杂度，以及与课程讲义概念的对应关系。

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

### 4.3 与讲义概念的对应

- CFG 是讲义“数据流分析 I”中到达定值等分析的底层表示；M2 的污点传播将在同一表示上以 worklist 求不动点。
- `true/false` 边对应分支谓词，是 M2“路径不可行即不传播”和 M4 路径回溯的结构基础。

### 4.4 有意的近似（与 devlog 决策一致）

- `with`、`match`、嵌套函数/类定义按普通语句处理，内部结构不展开；
- `return`/`break` 与 `finally` 的交互按顺序路径近似，不重建“跳过 finally”的精确语义；
- `and`/`or` 短路不拆分为独立节点：条件整体作为块谓词，短路语义放到 M2 的路径条件（守卫合取）中处理。

## 5. 规划中的算法（占位，随实现更新）

### 5.1 过程内污点（M2）

- 污点格：标签集合幂集，`⊔` 为并集；前向 may 分析；worklist 不动点。
- 与讲义对应：到达定值（reaching definitions）框架，抽象域换成污点标签集。

### 5.2 过程间摘要（M3）

- `summary(f) = {param → return, param → sink, param → param}`；调用图自底向上，递归用不动点；上下文敏感作为开关。
- 与讲义对应：函数摘要等价于过程间分析的传递函数组合；IFDS 要求流函数可分配，污点集合传播满足该性质。

### 5.3 路径回溯（M2/M4）

- 从 sink 沿 def-use 链与调用边反向回溯到 source；同一 (source, sink) 保留最短路径。
