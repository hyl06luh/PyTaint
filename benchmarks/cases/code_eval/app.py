from flask import request

def h():
    return eval(request.args.get("expr"))
