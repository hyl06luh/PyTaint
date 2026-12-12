import os

from flask import request

def run(cmd=None):
    os.system(cmd)

def h():
    run(cmd=request.args.get("c"))
