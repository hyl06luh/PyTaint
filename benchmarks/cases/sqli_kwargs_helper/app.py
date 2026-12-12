from flask import request

def run_sql(cur, sql):
    cur.execute(sql)

def h(cur):
    run_sql(cur, sql=request.args.get("q"))
