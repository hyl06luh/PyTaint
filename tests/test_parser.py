import tempfile
import unittest
from pathlib import Path

from pytaint.frontend.parser import scan_path

SAMPLE = '''
from flask import Flask, request

app = Flask(__name__)


@app.route("/search")
def search():
    q = request.args.get("q")
    return q


class View:
    def helper(self):
        return 1
'''


class ParserTest(unittest.TestCase):
    def test_indexes_functions_classes_and_routes(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "app.py").write_text(SAMPLE, encoding="utf-8")
            index = scan_path(tmp)

            self.assertEqual(index.file_count, 1)
            self.assertEqual(index.function_count, 2)
            self.assertEqual(index.class_count, 1)

            routes = list(index.iter_routes())
            self.assertEqual(len(routes), 1)
            self.assertEqual(routes[0].path, "/search")
            self.assertEqual(routes[0].view, "search")
            self.assertEqual(routes[0].framework, "flask")

    def test_shortcut_decorator_is_recognized(self):
        source = '''
from flask import Flask
app = Flask(__name__)

@app.get("/health")
def health():
    return "ok"
'''
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "app.py").write_text(source, encoding="utf-8")
            routes = list(scan_path(tmp).iter_routes())
            self.assertEqual([r.path for r in routes], ["/health"])

    def test_syntax_error_is_recorded_not_fatal(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "broken.py").write_text("def (", encoding="utf-8")
            index = scan_path(tmp)
            self.assertEqual(index.file_count, 0)
            self.assertEqual(len(index.errors), 1)

    def test_utf8_bom_file_is_parsed(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "app.py").write_text(SAMPLE, encoding="utf-8-sig")
            index = scan_path(tmp)
            self.assertEqual(index.file_count, 1)
            self.assertEqual(index.errors, [])
            self.assertEqual(index.function_count, 2)

    def test_gbk_file_falls_back(self):
        source = 'def f():\n    # 中文注释\n    return 1\n'
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "app.py").write_text(source, encoding="gbk")
            index = scan_path(tmp)
            self.assertEqual(index.file_count, 1)
            self.assertEqual(index.errors, [])

    def test_single_file_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "app.py")
            path.write_text(SAMPLE, encoding="utf-8")
            index = scan_path(path)
            self.assertEqual(index.file_count, 1)

    def test_missing_path_raises(self):
        with self.assertRaises(FileNotFoundError):
            scan_path(Path(tempfile.gettempdir()) / "pytaint-not-exists-8f3a")


if __name__ == "__main__":
    unittest.main()
