from django.urls import path
from django.utils.html import escape

def view(request):
    name = request.GET.get("name")
    return escape(name)

urlpatterns = [
    path("hello/", view),
]
