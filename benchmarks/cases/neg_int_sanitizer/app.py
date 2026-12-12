import os

from flask import request

def h():
    port = int(request.args.get("port"))
    os.system("ping -p " + str(port))
