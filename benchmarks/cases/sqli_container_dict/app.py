from flask import request

def h(cur):
    params = {}
    params["q"] = request.args.get("q")
    cur.execute("SELECT * FROM t WHERE a = '" + params["q"] + "'")
