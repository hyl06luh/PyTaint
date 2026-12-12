import os

from flask import request

def build():
    return "ping -c 1 " + request.args.get("host")

def h():
    os.system(build())
