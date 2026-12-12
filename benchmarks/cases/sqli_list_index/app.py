from flask import request

def h(cur):
    values = request.args.getlist("q")
    cur.execute("SELECT * FROM t WHERE a = '" + values[0] + "'")
