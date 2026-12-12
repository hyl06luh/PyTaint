import subprocess

from flask import request

def h():
    path = request.args.get("p")
    subprocess.check_output("ls " + path, shell=True)
