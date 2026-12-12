from flask import request

def h(cur):
    q = request.args.get("q")
    sql = "SELECT * FROM t WHERE a IN ("
    for i in range(2):
        sql += "'" + q + "',"
    cur.execute(sql)
