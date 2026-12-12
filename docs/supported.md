# 支持矩阵（M0）

本文件是 PyTaint 的能力边界声明。**M0 阶段所有分析能力均为“计划中”**，工具只建立索引，不产生任何漏洞结论。
每完成一个里程碑，必须同步更新此表；未列出的 API 一律视为“不支持”，不做隐式承诺。

## 1. 语言与框架

| 项 | 状态 | 里程碑 | 说明 |
| --- | --- | --- | --- |
| Python 3.10+ 语法解析 | 支持 | M0 | 基于标准库 `ast` |
| 源码编码 | 支持 | M6 | UTF-8（含 BOM）；解码失败回退 GBK，仍失败记为解析错误 |
| 函数级 CFG 构建 | 支持 | M1 | 语句级基本块 + 虚拟出口块；`pytaint cfg --dot` 导出 Graphviz |
| Flask 装饰器路由 | 支持（仅识别） | M0 | `@app.route`、`@app.get/post/put/delete/patch` |
| Flask 请求对象污点建模 | 计划中 | M4 | `request.args/form/json/cookies/headers/files` |
| Django `urlpatterns` 路由 | 支持 | M4 | `path()` / `re_path()` / `url()` |
| Django 请求对象污点建模 | 支持 | M4 | `request.GET/POST/body/META` |
| 异步视图（`async def`） | 计划中 | M2 | 语法已索引，数据流待支持 |
| 类方法 / 继承 | 部分 | M3 | 方法已索引，动态分派保守处理 |

## 2. Source（污点源）

| 类别 | 状态 | 里程碑 |
| --- | --- | --- |
| Flask `request.args/form/json/cookies/headers/values/files` | 支持 | M2 |
| Django `request.GET/POST/body/META` | 支持 | M4 |
| `input()`、命令行参数 | 不支持 | — |
| 数据库读出的数据 | 不支持 | — |

## 3. Sink（危险操作）

| 类别 | 示例 | 状态 | 里程碑 |
| --- | --- | --- | --- |
| SQL 执行 | 任意接收者的 `.execute` / `.executemany` | 支持 | M2 |
| 命令执行 | `os.system`、`os.popen`、`subprocess.*` | 支持 | M2 |
| 动态代码 | `eval`、`exec` | 支持 | M2 |
| 文件访问 | `open`（仅第 0 个参数敏感） | 支持 | M2 |
| 模板注入 | `render_template_string` | 支持 | M2 |
| 反序列化 | `pickle.loads`、`yaml.load` | 计划中 | M4 |

## 4. Sanitizer（净化）

| 类别 | 示例 | 状态 | 里程碑 |
| --- | --- | --- | --- |
| HTML 转义 | `escape`、`markupsafe.escape` | 支持 | M2 |
| 数值转换 | `int()`、`float()` | 支持 | M2 |
| Shell 转义 | `shlex.quote` | 支持 | M2 |
| 路径规范化 | `os.path.basename`、`secure_filename` | 支持 | M2 |
| 参数化查询识别 | SQL 占位符 + 参数分离 | 支持 | M2（经 sink 敏感参数位置实现） |

## 5. 输出与集成

| 项 | 状态 | 里程碑 |
| --- | --- | --- |
| text 报告 | 支持 | M0 |
| json 报告 | 支持 | M0 |
| 污点发现与完整逐跳路径（`hops`，封顶 8 跳） | 支持 | M2–M4 |
| 路径可行性判定（SMT） | 未排期（可选） | — |
| SARIF（GitHub Code Scanning，含 codeFlows） | 支持 | M4 |
| CI 退出码策略（高危 → 1，`--exit-zero` 可关） | 支持 | M2 |

## 6. 已知不支持（永久或长期）

- 运行时动态生成的代码（`eval` 拼出的模块、`exec` 注入）。
- 元类、`__getattr__` 等动态属性协议。
- 跨语言分析（模板内 JS、前端代码）。
- 第三方库内部的传播（仅按规则建模入口/出口）。
- 并发与多进程语义。

## 7. 已知近似与误报来源（M1–M3）

以下不是缺陷而是声明的建模口径，详见 `docs/design.md` 4.4、5.5 与 6.4 节：

### CFG 层（M1）

- `with` 视为普通语句块，不建模上下文管理器的异常路径。
- `match`、嵌套函数/类定义按普通语句处理，内部结构不展开。
- `try` 的异常边以块为粒度；`break`/`return` 与 `finally` 的交互按顺序路径近似。
- `and`/`or` 短路不拆分为独立 CFG 节点（放到 M2 路径条件处理）。

### 污点层（M2/M3）

- 过程间为上下文不敏感摘要（0-CFA 风格合并调用点）。
- import 别名只解析一层；二级别名（`from a import x as y` 后再 `from b import y as z`）不追踪。
- 项目内函数按“名字末段”解析调用，无类型信息：同名方法会共享摘要，可能引入不精确。
- 任意（非项目内）调用的返回值保守携带实参污点（如 `len(x)`），可能误报。
- `.execute` / `.open` 按方法名匹配，无类型信息，同名方法（如 `ThreadPoolExecutor.execute`）可能误报。
- sink 声明 `positions` 时只检查位置参数；关键字实参（如 `open(file=...)`）不检查。
- 属性/下标写入污染整个基础变量（容器级近似），不做字段级 kill。
- 只分析函数体内语句：模块级（函数外）代码不产生污点事实。
