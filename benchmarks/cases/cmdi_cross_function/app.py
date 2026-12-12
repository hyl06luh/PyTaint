import os

from flask import request

def run(cmd):
    os.system(cmd)

def h():
    run(request.args.get("c"))
