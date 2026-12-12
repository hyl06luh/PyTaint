import os
import shlex

from flask import request

def h():
    name = request.args.get("name")
    os.system("echo " + shlex.quote(name))
