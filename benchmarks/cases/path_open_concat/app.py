from flask import request

def h():
    name = request.args.get("name")
    return open("files/" + name).read()
