import subprocess

from flask import request

def h():
    host = request.args.get("host")
    subprocess.run("ping " + host, shell=True)
