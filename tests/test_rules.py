import tempfile
import textwrap
import unittest
from pathlib import Path

from pytaint.analysis.intra import analyze_project
from pytaint.frontend.cfg import build_cfgs
from pytaint.frontend.parser import scan_path
from pytaint.models.rules import default_ruleset, load_ruleset


def write_rules(text: str) -> Path:
    tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8")
    tmp.write(textwrap.dedent(text))
    tmp.close()
    return Path(tmp.name)


class DefaultRulesTest(unittest.TestCase):
    def test_packaged_rules_cover_sources_sinks_sanitizers(self):
        rules = default_ruleset()
        self.assertIn("request.args", rules.sources)
        self.assertIn("request.GET", rules.sources)
        self.assertTrue(rules.is_source_call("request.args.get"))
        self.assertIn("request.url", rules.sources)
        self.assertIn("request.get_json", rules.source_calls)
        self.assertTrue(rules.is_source_call("flask.request.get_json"))
        self.assertTrue(rules.is_sanitizer_call("int"))
        self.assertTrue(rules.is_sanitizer_call("len"))
        self.assertTrue(rules.is_sanitizer_call("isinstance"))
        info = rules.sink_info("cur.execute")
        self.assertIsNotNone(info)
        self.assertEqual(info[1], "SQLI")
        self.assertEqual(info[4], (0,))
        self.assertEqual(rules.sink_info("flask.render_template_string")[1], "XSS")

    def test_django_mark_safe_is_sink(self):
        info = default_ruleset().sink_info("mark_safe")
        self.assertIsNotNone(info)
        self.assertEqual(info[1], "XSS")


class LoaderTest(unittest.TestCase):
    def test_user_file_overrides_sink_and_adds_source(self):
        path = write_rules(
            """
            version: 1
            sources:
              - match: attr
                name: request.custom
            sinks:
              - match: call
                name: execute
                severity: medium
                cwe: CWE-89
                positions: [0]
              - match: call
                name: danger
                severity: high
                cwe: CWE-78
                type: CMDI
            sanitizers:
              - match: call
                name: clean
            """
        )
        rules = load_ruleset([path])
        self.assertIn("request.custom", rules.sources)
        self.assertEqual(rules.sink_info("execute")[2], "medium")
        self.assertEqual(rules.sink_info("obj.danger")[1], "CMDI")
        self.assertTrue(rules.is_sanitizer_call("clean"))

    def test_call_source_is_loaded(self):
        path = write_rules(
            """
            version: 1
            sources:
              - match: attr
                name: request.payload
              - match: call
                name: request.read_payload
            """
        )
        rules = load_ruleset([path])
        self.assertIn("request.payload", rules.sources)
        self.assertIn("request.read_payload", rules.source_calls)
        self.assertTrue(rules.is_source_attr("app.request.payload"))
        self.assertTrue(rules.is_source_call("app.request.read_payload"))

    def test_invalid_source_match_is_rejected(self):
        path = write_rules(
            """
            version: 1
            sources:
              - match: import
                name: somewhere
            """
        )
        with self.assertRaises(ValueError):
            load_ruleset([path])

    def test_missing_cwe_is_rejected(self):
        path = write_rules(
            """
            version: 1
            sinks:
              - match: call
                name: danger
                severity: high
            """
        )
        with self.assertRaises(ValueError):
            load_ruleset([path])

    def test_invalid_severity_is_rejected(self):
        path = write_rules(
            """
            version: 1
            sinks:
              - match: call
                name: danger
                severity: severe
                cwe: CWE-78
            """
        )
        with self.assertRaises(ValueError):
            load_ruleset([path])

    def test_unsupported_version_is_rejected(self):
        path = write_rules("version: 2\nsources: []\n")
        with self.assertRaises(ValueError):
            load_ruleset([path])


class CustomRuleIntegrationTest(unittest.TestCase):
    def test_custom_sink_triggers_finding(self):
        rules_path = write_rules(
            """
            version: 1
            sinks:
              - match: call
                name: danger_sink
                severity: high
                cwe: CWE-78
                type: CMDI
            """
        )
        rules = load_ruleset([rules_path], base=default_ruleset())

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "m.py")
            path.write_text(
                textwrap.dedent(
                    """
                    from flask import request

                    def h():
                        danger_sink(request.args.get("x"))
                    """
                ),
                encoding="utf-8",
            )
            index = scan_path(path)
            findings = analyze_project(index, build_cfgs(index), ruleset=rules)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vuln_type, "CMDI")
        self.assertEqual(findings[0].cwe, "CWE-78")


if __name__ == "__main__":
    unittest.main()
