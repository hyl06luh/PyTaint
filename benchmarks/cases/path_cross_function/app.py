from flask import request

def read(path):
    return open(path).read()

def h():
    return read(request.args.get("p"))
