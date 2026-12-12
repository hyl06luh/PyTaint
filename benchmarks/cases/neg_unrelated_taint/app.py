import os

from flask import request

def h():
    q = request.args.get("q")
    os.system("ls -l")
    return q
