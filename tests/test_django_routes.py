import tempfile
import textwrap
import unittest
from pathlib import Path

from pytaint.frontend.parser import scan_path


def scan_source(source: str):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp, "urls.py")
        path.write_text(textwrap.dedent(source), encoding="utf-8")
        return scan_path(path)


class DjangoRouteTest(unittest.TestCase):
    def test_urlpatterns_path_and_re_path(self):
        index = scan_source(
            """
            from django.urls import include, path, re_path

            from app import views

            urlpatterns = [
                path("items/<int:pk>/", views.detail, name="detail"),
                re_path(r"^legacy/(?P<id>\\d+)$", views.legacy),
                path("about/", views.about),
            ]
            """
        )
        routes = list(index.iter_routes())
        self.assertEqual(len(routes), 3)
        self.assertEqual(routes[0].path, "items/<int:pk>/")
        self.assertEqual(routes[0].view, "views.detail")
        self.assertEqual(routes[0].framework, "django")
        self.assertEqual(routes[1].path, r"^legacy/(?P<id>\d+)$")
        self.assertEqual(routes[2].view, "views.about")

    def test_non_route_calls_are_ignored(self):
        index = scan_source(
            """
            urlpatterns = [
                other_helper("not-a-route", handler),
            ]
            """
        )
        self.assertEqual(list(index.iter_routes()), [])


if __name__ == "__main__":
    unittest.main()
