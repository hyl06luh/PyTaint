# 5 分钟演示脚本

用途：课程展示 / README 录屏。全程只依赖本仓库与 Python 3.10+。
录制前建议先执行 `python scripts/demo.py` 确认输出与工具一致。

## 0. 准备（约 20 秒）

```bash
python -m pip install -e ".[dev]"
pytaint --version
```

预期：`pytaint 0.7.0`。

## 1. 扫描示例应用（约 40 秒）

```bash
pytaint scan examples/vuln_flask
```

讲解点：会输出 4 条污点路径（SQLI/CMDI/PATH/XSS），每条带 source 与 sink 行号；
`/safe` 的参数化查询不报警——sink 只检查 SQL 字符串参数（`positions: [0]`）。

预期片段：

```
PyTaint 0.7.0 — Python Web 污点分析器
...
发现 4 条疑似污点路径:
  [HIGH] SQLI(CWE-89) app.py:23 sink=cursor.execute
      flow: app.py:20(request.args.get) -> app.py:23(cursor.execute)
```

## 2. 展示 hop 链与 JSON 结构（约 50 秒）

```bash
pytaint scan examples/vuln_flask --format json --exit-zero
```

讲解点：`findings[].hops` 是 source → 中间赋值 → sink 的位点序列，SARIF 的
`codeFlows` 直接复用它；`stats` 里同时给出文件/函数/路由/发现计数。

## 3. SARIF 与 CI 门禁（约 40 秒）

```bash
pytaint scan examples/vuln_flask --format sarif --exit-zero > pytaint.sarif
head -c 400 pytaint.sarif
```

讲解点：SARIF 2.1.0 可直接上传 GitHub Code Scanning；不加 `--exit-zero` 时
存在 high 级发现会返回退出码 1，可作为 CI 门禁。

## 4. 控制流图（约 30 秒）

```bash
pytaint cfg examples/vuln_flask --function search --dot | head -20
```

讲解点：语句级基本块、`true/false` 分支边、`return` 边；装了 Graphviz 可
`--out cfg.dot` 后渲染（本仓库 CI 不依赖 Graphviz，只校验 DOT 结构）。

## 5. 自定义规则（约 60 秒）

```bash
cat > /tmp/my-rules.yaml <<'YAML'
version: 1
sinks:
  - match: call
    name: danger_sink
    type: CMDI
    severity: high
    cwe: CWE-78
YAML
mkdir -p /tmp/demo-app && cat > /tmp/demo-app/app.py <<'PY'
from flask import request


def h():
    danger_sink(request.args.get("x"))
PY
pytaint scan /tmp/demo-app --rules /tmp/my-rules.yaml
```

讲解点：`--rules` 在默认规则上扩展；加载器会校验 severity/cwe，写错直接报错退出（退出码 2）。

## 6. 评测与消融（约 50 秒）

```bash
python benchmarks/evaluate.py --ablation --baselines
```

讲解点：40 个标注用例、finding 级 P/R/F1；消融显示净化规则与过程间摘要各自的作用；
Bandit 作为基线的 case 级对比（本机未装 Semgrep 时标记 unavailable）。

## 录制检查清单

- [ ] 终端字号 ≥ 16，深色背景，窗口宽度足够放下 flow 行；
- [ ] 先跑一遍 `python scripts/demo.py`，确认无环境差异；
- [ ] 演示中明确说出“参数化查询为什么是负例”“hop 链如何生成”；
- [ ] 结尾展示 README 的评测表格与 GitHub 仓库链接；
- [ ] 视频 3–5 分钟，命名 `PyTaint-demo.mp4`，放到 README 的 demo 小节。
