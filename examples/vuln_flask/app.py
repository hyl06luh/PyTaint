"""故意含漏洞的 Flask 示例应用，仅用于 PyTaint 的静态分析示例与回归测试。

警告：此文件中的代码不安全，禁止部署或用于生产环境。
"""

import os
import sqlite3

from flask import Flask, render_template_string, request

app = Flask(__name__)


def get_db():
    return sqlite3.connect("demo.db")


@app.route("/search")
def search():
    keyword = request.args.get("q", "")
    cursor = get_db().cursor()
    # SQL 注入：f-string 拼接用户输入
    cursor.execute(f"SELECT * FROM items WHERE name = '{keyword}'")
    return str(cursor.fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # 命令注入：用户输入直接进入 shell
    os.system("ping -c 1 " + host)
    return "ok"


@app.route("/download")
def download():
    name = request.args.get("name", "")
    # 路径穿越：未规范化用户提供的文件名
    with open(os.path.join("files", name)) as handle:
        return handle.read()


@app.route("/hello")
def hello():
    name = request.args.get("name", "world")
    # 模板注入：用户输入进入模板源码
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/safe")
def safe():
    keyword = request.args.get("q", "")
    cursor = get_db().cursor()
    # 安全写法：参数化查询，M2 起应作为负例（不报告）
    cursor.execute("SELECT * FROM items WHERE name = ?", (keyword,))
    return str(cursor.fetchall())


if __name__ == "__main__":
    app.run(debug=True)
