from flask import escape, render_template_string, request

def h():
    name = request.args.get("name")
    return render_template_string("<h1>" + escape(name) + "</h1>")
