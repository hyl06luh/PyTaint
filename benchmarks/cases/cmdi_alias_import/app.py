from os import system as run_cmd

from flask import request

def h():
    run_cmd(request.args.get("c"))
