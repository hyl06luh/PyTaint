# vuln_flask 示例

故意包含四类漏洞的 Flask 应用，仅用于演示与回归测试，**不要部署**。

| 路由 | 漏洞类型 | 期望（M2 起） |
| --- | --- | --- |
| `/search` | SQL 注入（f-string 拼接） | 报告 high / CWE-89 |
| `/ping` | 命令注入（字符串拼接进 `os.system`） | 报告 high / CWE-78 |
| `/download` | 路径穿越（未规范化文件名） | 报告 medium / CWE-22 |
| `/hello` | 模板注入（拼接进 `render_template_string`） | 报告 high / CWE-1336 |
| `/safe` | 参数化查询 | 不报告（负例） |

M0 阶段只验证索引结果：应识别出 1 个 Python 文件、5 个路由、6 个函数。

```bash
pytaint scan examples/vuln_flask
```
