from flask import request

def h():
    q = request.args.get("q")
    print(q)
    return q
