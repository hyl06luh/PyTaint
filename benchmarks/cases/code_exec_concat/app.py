from flask import request

def h():
    value = request.args.get("v")
    exec("print(" + value + ")")
