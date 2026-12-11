# 开发日志（Devlog）

按里程碑记录关键决策、问题与数据。作用：给评分者看演进过程，给开发者自己留决策依据。每个里程碑收尾时新增一节；中间的重大返工也单独记录。

## M0 — 仓库骨架（2026-12-12）

### 目标与结果

建立可安装、可运行、可测试的仓库骨架。结果：`pytaint scan` 可用，8 个测试通过，CI 就绪。

### 决策记录

1. **M0 就交付“能跑的 CLI”，而不是空目录。**
   理由：纵向切片能让后续每个里程碑都有可演示产物；把 CLI、报告渲染、退出码这些“接缝”最先定下来，避免 M4 才发现接口不匹配。
2. **索引层放在 `frontend/parser.py`，返回 `ProjectIndex` 数据类，而不是直接打印。**
   理由：M1 的 CFG 构建和 M2 的数据流都需要以函数为单位遍历，索引层是它们共同的输入；CLI 只负责展示。
3. **路由识别只支持 Flask 装饰器形式，Django `urlpatterns` 留到 M4。**
   理由：课程演示以 Flask 为主；Django 路由是配置对象而非装饰器，建模方式不同，M0 硬塞会引入半成品。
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
