# 贡献与开发规范

本项目按课程实践要求以“代码质量 + 文档”评分，因此文档与测试是交付物的一部分，不是事后补写。本文件规定开发过程中的强制约定。

## 1. 分支与提交

- 主分支 `main`；里程碑功能在 `feat/m1-cfg` 这类分支上开发，自测通过后合入。
- 提交信息用 Conventional Commits 前缀：`feat` / `fix` / `docs` / `test` / `refactor` / `chore`。
- 每个里程碑合入后在 `main` 打 tag：`m0-skeleton`、`m1-frontend` …… 最终发布 `v0.6.0`（当前发布）。
- 一个 commit 只做一件事；不要把文档更新和算法修改混在同一个 commit 里。

## 2. 代码质量要求

- 公开函数必须有类型注解与 docstring（说明输入、输出、边界行为）。
- 模块级 docstring 说明该层职责与所属里程碑；占位模块写明“何时实现”。
- 不引入分析核心之外的第三方依赖；确需引入时先在 devlog 中记录理由。
- 新增或修改的行为必须有对应测试；修 bug 前先写一个能复现的失败用例。
- CI 必须全绿才能合入；本地用 `python -m pytest` 验证。

## 3. 文档同步义务（评分相关，强制）

每完成一个里程碑（或一次显著行为变更），必须按以下清单逐项检查：

| 文档 | 触发条件 | 检查点 |
| --- | --- | --- |
| `CHANGELOG.md` | 任何对外可见变化 | 新增 / 修复 / 破坏性变化各归其位 |
| `docs/supported.md` | 能力边界变化 | 支持矩阵状态与里程碑列更新；“不支持”清单是否需要扩充 |
| `README.md` | 状态、用法、安装方式变化 | 里程碑状态表、使用示例与实际输出一致 |
| `docs/devlog.md` | 每个里程碑收尾 | 记录决策与理由、遇到的问题、评测数字 |
| `docs/design.md` | 算法或架构变化 | 新增算法的输入输出、复杂度、与讲义概念的对应 |
| `docs/configuration.md` | 配置字段、默认值或优先级变化 | 与 `pytaint/config.py` 校验和 CLI 合并逻辑一致 |
| `docs/rules.md` | 规则 schema 或默认规则变化 | 与 `pytaint/data/rules/*.yaml` 和加载器校验保持一致 |
| `docs/evaluation.md` | 数据集、指标或评测结果变化 | 数字与 `benchmarks/results/summary.json` 一致 |
| `docs/demo.md` | 用法、输出或演示流程变化 | 演示命令与 `scripts/demo.py` 的实际输出一致 |
| 代码 docstring | 新增公开 API | 与实现一致，不写空泛描述 |

“文档落后于代码”视为未完成该里程碑。

## 4. 里程碑定义

里程碑、完成判据与时间安排见仓库外的《PyTaint 项目开发流程大纲》（随仓库根目录的 README 状态表同步）。每个里程碑的验收以“判据逐条可验证”为准，不以“代码写完了”为准。

## 5. 本地验证流程

```bash
python -m pip install -e ".[dev]"
python -m pytest
pytaint scan examples/vuln_flask
pytaint scan examples/vuln_flask --format json
```

涉及打包或入口点变化时，另需在干净的虚拟环境中重跑 `pip install -e .` 与 `pytaint --version`。

本机（Windows）注意：setuptools 缺 `bdist_wheel`，使用 `--no-build-isolation` 安装前需先执行 `python -m pip install wheel`；CI（Linux）无需此步骤。
