from flask import request

def read_q():
    return request.args.get("q")

def h(cur):
    cur.execute("SELECT * FROM t WHERE a = '" + read_q() + "'")
