import json
import unittest
from pathlib import Path

from benchmarks.evaluate import Case, ablation, evaluate, load_cases, type_breakdown

CASES = Path(__file__).resolve().parents[1] / "benchmarks" / "cases"


class CaseSchemaTest(unittest.TestCase):
    def test_forty_cases_with_app_and_valid_manifest(self):
        cases = load_cases(CASES)
        self.assertEqual(len(cases), 40)

        for case in cases:
            with self.subTest(case=case.name):
                self.assertTrue((case.path / "app.py").is_file())
                for expectation in case.expected:
                    self.assertEqual(expectation["file"], "app.py")
                    self.assertIsInstance(expectation["line"], int)
                    self.assertGreaterEqual(expectation["line"], 1)

    def test_dataset_contains_negatives(self):
        cases = load_cases(CASES)
        negatives = [
            case
            for case in cases
            if any(not e.get("should_report", True) for e in case.expected)
            or not case.expected
        ]
        self.assertGreaterEqual(len(negatives), 8)

    def test_expected_lines_point_at_sink_tokens(self):
        for case in load_cases(CASES):
            lines = (case.path / "app.py").read_text(encoding="utf-8").splitlines()
            for expectation in case.expected:
                if not expectation.get("sink"):
                    continue
                line = lines[expectation["line"] - 1]
                token = expectation["sink"].rsplit(".", 1)[-1]
                if token in line:
                    continue
                # import 别名用例的 sink 名是解析后的真名（如 os.system），
                # 源码行只保留别名调用；此时退化为“该行必须是一次调用”
                self.assertIn("(", line, f"{case.name}:{expectation['line']}")


class MetricsTest(unittest.TestCase):
    def test_full_configuration_is_clean_on_curated_set(self):
        metrics, details = evaluate(load_cases(CASES))
        self.assertEqual(metrics.fp, 0)
        self.assertEqual(metrics.fn, 0)
        self.assertEqual(metrics.precision, 1.0)
        self.assertEqual(metrics.recall, 1.0)
        self.assertEqual([d["case"] for d in details if d["fp"] or d["fn"]], [])

    def test_ablation_no_sanitizer_increases_false_positives(self):
        cases = load_cases(CASES)
        summary = ablation(cases)
        full = summary["full"]
        no_sanitizer = summary["no_sanitizer"]
        self.assertGreater(no_sanitizer["fp"], full["fp"])
        self.assertLess(no_sanitizer["precision"], full["precision"])

    def test_ablation_no_interprocedural_reduces_recall(self):
        cases = load_cases(CASES)
        summary = ablation(cases)
        self.assertLess(summary["no_interprocedural"]["recall"], summary["full"]["recall"])


class ReportTest(unittest.TestCase):
    def test_summary_files_are_generated(self):
        import tempfile

        from benchmarks.evaluate import write_reports

        metrics, details = evaluate(load_cases(CASES))
        payload = {
            "cases": 40,
            "overall": metrics.as_dict(),
            "by_type": {},
            "details": details,
        }
        with tempfile.TemporaryDirectory() as tmp:
            write_reports(Path(tmp), payload)
            summary = json.loads((Path(tmp) / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["cases"], 40)
            self.assertIn("总体指标", (Path(tmp) / "summary.md").read_text(encoding="utf-8"))


class TypeBreakdownTest(unittest.TestCase):
    def test_uses_recorded_matched_indices(self):
        case = Case(
            name="x",
            path=Path("."),
            expected=[
                {"file": "app.py", "line": 1, "type": "SQLI", "should_report": True},
                {"file": "app.py", "line": 2, "type": "CMDI", "should_report": True},
            ],
        )
        details = [{"case": "x", "tp": 1, "fp": 0, "fn": 1, "matched": [1], "findings": []}]
        stats = type_breakdown([case], details)
        # 命中第二个、漏掉第一个：不能按 "index < tp" 归属
        self.assertEqual(stats["SQLI"]["fn"], 1)
        self.assertEqual(stats["CMDI"]["tp"], 1)


if __name__ == "__main__":
    unittest.main()
