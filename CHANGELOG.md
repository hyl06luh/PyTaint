# Changelog

本文件记录 PyTaint 的所有对外可见变化。
格式基于 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [SemVer](https://semver.org/lang/zh-CN/)。
每个里程碑合入时必须新增一个条目；未发布的变化放在 `Unreleased` 下。

## [Unreleased]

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

### Notes

- M0 阶段 `findings` 恒为空数组，`analysis.enabled` 为 `false`；污点分析自 M2 起接入，届时本文件将新增 `Changed` 条目。
- 安装方式：`python -m pip install -e .`；如本机 setuptools 较旧，可加 `--no-build-isolation`。
