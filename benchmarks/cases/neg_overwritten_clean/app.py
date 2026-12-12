import os

from flask import request

def h():
    q = request.args.get("q")
    q = "constant"
    os.system(q)
