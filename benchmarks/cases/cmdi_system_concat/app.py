import os

from flask import request

def h():
    host = request.args.get("host")
    os.system("ping -c 1 " + host)
