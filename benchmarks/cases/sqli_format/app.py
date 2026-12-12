from flask import request

def h(cur):
    q = request.args.get("q")
    cur.execute("SELECT * FROM t WHERE a = '{}'".format(q))
