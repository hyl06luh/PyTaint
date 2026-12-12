import os

from flask import request

def h():
    name = request.args.get("name")
    os.popen("echo " + name)
