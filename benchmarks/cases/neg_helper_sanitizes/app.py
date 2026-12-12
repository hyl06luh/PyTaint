import os

from flask import escape, request

def run(cmd):
    safe = escape(cmd)
    os.system(safe)

def h():
    run(request.args.get("c"))
