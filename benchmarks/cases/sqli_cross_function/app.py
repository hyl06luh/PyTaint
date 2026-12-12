from flask import request

def query(cur, q):
    cur.execute("SELECT * FROM t WHERE a = '" + q + "'")

def h(cur):
    query(cur, request.args.get("q"))
