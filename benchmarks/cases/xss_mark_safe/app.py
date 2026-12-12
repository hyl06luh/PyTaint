from django.utils.safestring import mark_safe
from flask import request

def h():
    return mark_safe(request.GET.get("name"))
