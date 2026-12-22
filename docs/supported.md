# 支持矩阵

本文件说明 PyTaint 的支持矩阵与建模口径。未列出的 API 默认不在支持范围内。
每次能力变化必须同步更新此表。

## 1. 语言与框架

| 项 | 状态 | 里程碑 | 说明 |
| --- | --- | --- | --- |
| Python 3.10+ 语法解析 | 支持 | M0 | 基于标准库 `ast` |
| 源码编码 | 支持 | M6 | UTF-8（含 BOM）；解码失败回退 GBK，仍失败记为解析错误 |
| 函数级 CFG 构建 | 支持 | M1 | 语句级基本块 + 虚拟出口块；`pytaint cfg --dot` 导出 Graphviz |
| Flask 装饰器路由 | 支持（仅识别） | M0 | `@app.route`、`@app.get/post/put/delete/patch` |
| Flask 请求对象污点建模 | 支持 | M2–M7 | `request.args/form/json/cookies/headers/values/files/data` |
| Django `urlpatterns` 路由 | 支持 | M4 | `path()` / `re_path()` / `url()` |
| Django 请求对象污点建模 | 支持 | M4 | `request.GET/POST/body/META` |
| 异步视图（`async def` / `async for` / `async with`） | 支持 | M2/M3 | 均纳入 CFG 与数据流 |
| 类方法 / 继承 | 部分 | M3 | 方法已索引；调用按名字末段解析，继承/动态分派统一处理 |
| 方法接收者（`self`）污点 | 支持 | M9 | 经 `receiver_sinks` / `return_receiver` 摘要传播；整体建模，不区分属性 |
| 字段敏感访问路径（属性 / 常量下标） | 支持 | M11 | 写 `obj.a` 不影响 `obj.b`；路径级强更新；动态下标按容器级口径合并 |
| 容器字面量与解包精度 | 支持 | M12 | 常量键 dict / 无 `*` 的 list、tuple 按字段路径落位；等长解包逐元素（右侧先求值） |

## 2. Source（污点源）

| 类别 | 状态 | 里程碑 |
| --- | --- | --- |
| Flask `request.args/form/json/cookies/headers/values/files/data` | 支持 | M2–M7 |
| Flask `request.url/path/full_path/query_string` 与 `request.get_json()/get_data()` | 支持 | M13 |
| Flask 路由路径参数（`/user/<name>`、`<path:sub>`） | 支持 | M13 |
| Django `request.GET/POST/body/META` | 支持 | M4 |
| Django `request.FILES`、`request.get_full_path()` | 支持 | M13 |
| Django `path()` / `re_path()` 路径参数（`<name>`、`(?P<name>...)`） | 支持 | M13 |
| `input()`、命令行参数 | 未纳入默认范围 | — |
| 数据库读出的数据 | 未纳入默认范围 | — |

## 3. Sink（危险操作）

| 类别 | 示例 | 状态 | 里程碑 |
| --- | --- | --- | --- |
| SQL 执行 | 任意接收者的 `.execute` / `.executemany` | 支持 | M2 |
| 命令执行 | `os.system`、`os.popen`、`subprocess.*` | 支持 | M2 |
| 动态代码 | `eval`、`exec` | 支持 | M2 |
| 文件访问 | `open`（仅第 0 个参数敏感） | 支持 | M2 |
| 模板注入 | `render_template_string` | 支持 | M2 |
| 反序列化 | `pickle.loads/load`、`yaml.load/unsafe_load`、`marshal.loads` | 支持 | M7 |

## 4. Sanitizer（净化）

| 类别 | 示例 | 状态 | 里程碑 |
| --- | --- | --- | --- |
| HTML 转义 | `escape`、`markupsafe.escape` | 支持 | M2 |
| 数值转换 | `int()`、`float()` | 支持 | M2 |
| Shell 转义 | `shlex.quote` | 支持 | M2 |
| 路径规范化 | `os.path.basename`、`secure_filename` | 支持 | M2 |
| 参数化查询识别 | SQL 占位符 + 参数分离 | 支持 | M2（经 sink 敏感参数位置实现） |
| 安全内置调用（返回非字符串结果，不传播污点） | `len`、`bool`、`isinstance`、`issubclass`、`hash`、`id`、`type`、`callable`、`hasattr`、`any`、`all` | 支持 | M14 |

## 5. 输出与集成

| 项 | 状态 | 里程碑 |
| --- | --- | --- |
| text 报告 | 支持 | M0 |
| json 报告 | 支持 | M0 |
| 污点发现与完整逐跳路径（`hops`，封顶 8 跳） | 支持 | M2–M4 |
| 路径可行性判定（SMT） | 未纳入默认范围 | — |
| SARIF（GitHub Code Scanning，含 codeFlows） | 支持 | M4 |
| HTML 单文件报告（含代码片段，自动转义） | 支持 | M7 |
| 内联忽略注释（本行/下一行，可按类型） | 支持 | M7 |
| 基线文件（`--write-baseline` 生成、`--baseline` 应用） | 支持 | M7 |
| 退出码阈值 `--fail-on high/medium/low/none`（默认 high） | 支持 | M7 |
| `pytaint rules` 规则查看（text/json） | 支持 | M7 |
| `pytaint.toml` 项目配置（exclude/rules/baseline/fail-on/min-severity） | 支持 | M8 |
| `--exclude PATTERN` 路径排除（glob，可重复） | 支持 | M8 |
| `--min-severity low/medium/high` 报告过滤 | 支持 | M8 |
| 规则级忽略（`[[tool.pytaint.ignore]]` / `--ignore RULE:PATTERN`） | 支持 | M10 |

## 6. 范围外能力

以下能力不在默认分析范围内：

- 运行时动态生成的代码（`eval` 拼出的模块、`exec` 注入）。
- 元类、`__getattr__` 等动态属性协议。
- 跨语言分析（模板内 JS、前端代码）。
- 第三方库内部的传播（仅按规则建模入口/出口）。
- 并发与多进程语义。

## 7. 建模口径说明（M1–M14）

PyTaint 采用规则化、可解释的静态分析口径；下列条目说明各层的建模方式与处理原则，详见 `docs/design.md` 4.4、5.5、6.4 与 9 节：

### CFG 层（M1）

- `with` 视为普通语句块，不建模上下文管理器的异常路径。
- `match`、嵌套函数/类定义按普通语句处理，内部结构不展开。
- `try` 的异常边以块为粒度；`break`/`return` 与 `finally` 的交互按顺序路径处理。
- `and`/`or` 短路不拆分为独立 CFG 节点（放到 M2 路径条件处理）。

### 污点层（M2/M3）

- 过程间为上下文不敏感摘要（0-CFA 风格合并调用点）。
- import 别名解析一层；二级别名（`from a import x as y` 后再 `from b import y as z`）按原样处理。
- 项目内函数默认按“名字末段”解析调用；`self/cls.method()` 优先当前类（qualname 前缀）、裸名调用优先同文件（M14），其它同名候选仍合并摘要（无类型信息）。
- 项目外调用按“接收者 + 实参”合并返回值污点（统一口径）；默认规则把 `len`/`bool`/`isinstance`/`issubclass`/`hash`/`id`/`type`/`callable`/`hasattr`/`any`/`all` 视为不传播污点的内置调用（M14）。
- `.execute` / `.open` 按方法名匹配（如 `ThreadPoolExecutor.execute` 同样命中），无需类型信息。
- sink 声明 `positions` 时按位置参数检查（`open(file=...)` 的关键字形式不计入敏感位置）。
- 属性与常量下标按访问路径区分（M11）：`obj.a` 与 `obj.b`、`data["a"]` 与 `data["b"]` 互不影响；对路径赋值是强更新（重绑基础变量会清除其后代路径）。
- 动态下标（`x[i]`，`i` 非常量，含负整数下标）按容器级口径处理：合并到最左侧基础变量。
- 常量键容器字面量与等长解包按字段/元素粒度落位（M12）：`d = {"safe": "ok", "cmd": 污点}`、`a, b = "safe", 污点`；右侧先整体求值再写目标（`a, b = b, a` 语义正确）；右侧为变量解包时按常量下标字段逐元素读取。
- 星号解包（M14）：目标恰有一个 `*` 且右侧为不含 `*` 的字面量序列、长度足够时，前缀/后缀按位置落位，星号目标取剩余元素并集；含 `*` 的右侧字面量、非等长解包与对变量右侧的星号解包按整体赋值处理。
- 非恒定键 / `**` 展开按整体赋值处理。
- 读整个对象（`y = x`）包含其字段污点；读单个字段只包含该字段及其后代。
- 变量别名按基础变量口径：`alias = obj` 后写 `alias.cmd` 只记录在 `alias` 路径。
- 跨函数返回与传参按整体污点处理（函数返回容器、容器作为实参传入 callee）。
- 路由路径参数（M13）以 `request.view_args.<name>` 标签播种到同名形参：Flask 按（文件, 视图 qualname）匹配路由，Django 按 `view` 名字末段匹配（`include()` / 自定义路由器不在默认范围）；`int`/`float`/`uuid`/`any` 转换器参数视为已约束输入。
- `request.get_json()` / `request.get_data()` 等以 `match: call` 声明为 source；`request.*` 方法调用标签保留用户书写名（如 `request.get_json`）。
- 方法接收者按整体建模（M9）：接收者标签经祖先路径作用于全部 `self.attr` 读取；方法内具体 source 落到 `self.cmd` 路径后不再连带污染 `self.safe`。
- 多级接收者链（`self.inner()`）的 flow 只显示最外层调用点，sink 行号仍归位到内层 sink。
- 分析范围为函数体内语句（模块级代码不参与函数级数据流）。

### 抑制与基线（M7）

- 基线优先按 (文件, 行, 类型, sink, source_kind) 精确匹配；未命中时按忽略行号的模糊键 (文件, 类型, sink, source_kind) 匹配（M14，行号变化仍生效；同文件同类型同 sink 同 source 的其它行发现也会被抑制）。
- 内联忽略只作用于注释所在行与下一行；注释里的理由文本仅作记录，不参与匹配。
