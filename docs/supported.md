# 支持矩阵（M0）

本文件是 PyTaint 的能力边界声明。**M0 阶段所有分析能力均为“计划中”**，工具只建立索引，不产生任何漏洞结论。
每完成一个里程碑，必须同步更新此表；未列出的 API 一律视为“不支持”，不做隐式承诺。

## 1. 语言与框架

| 项 | 状态 | 里程碑 | 说明 |
| --- | --- | --- | --- |
| Python 3.10+ 语法解析 | 支持 | M0 | 基于标准库 `ast` |
| 函数级 CFG 构建 | 支持 | M1 | 语句级基本块 + 虚拟出口块；`pytaint cfg --dot` 导出 Graphviz |
| Flask 装饰器路由 | 支持（仅识别） | M0 | `@app.route`、`@app.get/post/put/delete/patch` |
| Flask 请求对象污点建模 | 计划中 | M4 | `request.args/form/json/cookies/headers/files` |
| Django `urlpatterns` 路由 | 计划中 | M4 | `path()` / `re_path()` |
| Django 请求对象污点建模 | 计划中 | M4 | `request.GET/POST/body/META` |
| 异步视图（`async def`） | 计划中 | M2 | 语法已索引，数据流待支持 |
| 类方法 / 继承 | 部分 | M3 | 方法已索引，动态分派保守处理 |

## 2. Source（污点源）

| 类别 | 状态 | 里程碑 |
| --- | --- | --- |
| Flask `request.args/form/json/cookies/headers/files` | 计划中 | M4 |
| Django `request.GET/POST/body/META` | 计划中 | M4 |
| `input()`、命令行参数 | 不支持 | — |
| 数据库读出的数据 | 不支持 | — |

## 3. Sink（危险操作）

| 类别 | 示例 | 状态 | 里程碑 |
| --- | --- | --- | --- |
| SQL 执行 | `cursor.execute`、`session.execute` | 计划中 | M2 |
| 命令执行 | `os.system`、`os.popen`、`subprocess.*` | 计划中 | M2 |
| 动态代码 | `eval`、`exec` | 计划中 | M2 |
| 文件访问 | `open`、`pathlib.Path.open` | 计划中 | M2 |
| 模板注入 | `render_template_string` | 计划中 | M4 |
| 反序列化 | `pickle.loads`、`yaml.load` | 计划中 | M4 |

## 4. Sanitizer（净化）

| 类别 | 示例 | 状态 | 里程碑 |
| --- | --- | --- | --- |
| HTML 转义 | `escape`、`markupsafe.escape` | 计划中 | M2 |
| 数值转换 | `int()`、`float()` | 计划中 | M2 |
| Shell 转义 | `shlex.quote` | 计划中 | M2 |
| 路径规范化 | `os.path.basename`、`secure_filename` | 计划中 | M2 |
| 参数化查询识别 | SQL 占位符 + 参数分离 | 计划中 | M2 |

## 5. 输出与集成

| 项 | 状态 | 里程碑 |
| --- | --- | --- |
| text 报告 | 支持（索引摘要） | M0 |
| json 报告 | 支持（索引摘要） | M0 |
| 漏洞路径（source → hops → sink） | 计划中 | M2 |
| SARIF（GitHub Code Scanning） | 计划中 | M4 |
| CI 退出码策略 | 计划中 | M2 |

## 6. 已知不支持（永久或长期）

- 运行时动态生成的代码（`eval` 拼出的模块、`exec` 注入）。
- 元类、`__getattr__` 等动态属性协议。
- 跨语言分析（模板内 JS、前端代码）。
- 第三方库内部的传播（仅按规则建模入口/出口）。
- 并发与多进程语义。

## 7. CFG 层的已知近似（M1）

以下不是缺陷而是声明的建模口径，详见 `docs/design.md` 4.4 节：

- `with` 视为普通语句块，不建模上下文管理器的异常路径。
- `match`、嵌套函数/类定义按普通语句处理，内部结构不展开。
- `try` 的异常边以块为粒度；`break`/`return` 与 `finally` 的交互按顺序路径近似。
- `and`/`or` 短路不拆分为独立 CFG 节点（放到 M2 路径条件处理）。
