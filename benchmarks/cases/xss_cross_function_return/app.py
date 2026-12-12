from flask import render_template_string, request

def render(name):
    return render_template_string("<h1>" + name + "</h1>")

def h():
    return render(request.args.get("name"))
