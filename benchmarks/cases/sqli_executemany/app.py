from flask import request

def h(cur):
    q = request.args.get("q")
    cur.executemany("INSERT INTO t VALUES ('" + q + "')")
