import json
import unittest
from pathlib import Path

from pytaint.report.sarif import SARIF_SCHEMA, SARIF_VERSION, build_sarif, render_sarif


class _FakeFinding:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


def sample_finding(**overrides):
    payload = dict(
        file="app.py",
        line=23,
        sink="cursor.execute",
        vuln_type="SQLI",
        severity="high",
        cwe="CWE-89",
        source_site="app.py:20",
        source_kind="request.args.get",
        flow="app.py:20(request.args.get) -> app.py:23(cursor.execute)",
        hops=("app.py:20", "app.py:23"),
    )
    payload.update(overrides)
    return _FakeFinding(**payload)


class SarifTest(unittest.TestCase):
    def test_schema_and_result_mapping(self):
        payload = build_sarif([sample_finding()])

        self.assertEqual(payload["version"], SARIF_VERSION)
        self.assertEqual(payload["$schema"], SARIF_SCHEMA)
        run = payload["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "PyTaint")
        self.assertEqual(len(run["results"]), 1)

        result = run["results"][0]
        self.assertEqual(result["ruleId"], "SQLI")
        self.assertEqual(result["level"], "error")
        location = result["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"], "app.py")
        self.assertEqual(location["region"]["startLine"], 23)
        # hop 链映射为 codeFlow
        thread = result["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual(len(thread), 2)
        self.assertEqual(
            thread[1]["location"]["physicalLocation"]["region"]["startLine"], 23
        )

    def test_medium_maps_to_warning_and_windows_uri_is_normalized(self):
        finding = sample_finding(
            file="pkg\\mod.py", sink="open", vuln_type="PATH",
            severity="medium", cwe="CWE-22", hops=(),
        )
        payload = build_sarif([finding])
        result = payload["runs"][0]["results"][0]
        self.assertEqual(result["level"], "warning")
        self.assertEqual(
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "pkg/mod.py",
        )
        self.assertNotIn("codeFlows", result)

    def test_rules_are_deduplicated(self):
        payload = build_sarif([sample_finding(), sample_finding(line=31)])
        rules = payload["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["id"], "SQLI")

    def test_render_is_valid_json(self):
        text = render_sarif([sample_finding()])
        parsed = json.loads(text)
        self.assertEqual(len(parsed["runs"][0]["results"]), 1)


if __name__ == "__main__":
    unittest.main()
