import os

from flask import request

def h():
    name = request.args.get("name")
    return open(os.path.join("files", os.path.basename(name))).read()
