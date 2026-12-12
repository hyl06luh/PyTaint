"""基准评测：finding 级指标、消融实验与基线对比（M5）。

用法：

```bash
python benchmarks/evaluate.py --min-recall 0.9
python benchmarks/evaluate.py --ablation --baselines
```
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from pytaint.analysis.intra import analyze_project
from pytaint.frontend.cfg import build_cfgs
from pytaint.frontend.parser import scan_path
from pytaint.models.rules import RuleSet, default_ruleset

ROOT = Path(__file__).resolve().parent
DEFAULT_CASES = ROOT / "cases"
DEFAULT_OUT = ROOT / "results"

# 直接以脚本方式运行（python benchmarks/evaluate.py）时，把仓库根加入
# sys.path，保证 `benchmarks.*` 包可导入
if __package__ in (None, ""):
    sys.path.insert(0, str(ROOT.parent))


@dataclass
class Case:
    name: str
    path: Path
    expected: list[dict]


@dataclass
class Metrics:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    seconds: float = 0.0

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 1.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0

    def as_dict(self) -> dict:
        return {
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "seconds": round(self.seconds, 4),
        }


def load_cases(cases_dir: Path | str = DEFAULT_CASES) -> list[Case]:
    cases: list[Case] = []
    for path in sorted(p for p in Path(cases_dir).iterdir() if p.is_dir()):
        expected_file = path / "expected.jsonl"
        expected: list[dict] = []
        if expected_file.exists():
            for line in expected_file.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    expected.append(json.loads(line))
        cases.append(Case(name=path.name, path=path, expected=expected))
    return cases


def run_case(case: Case, ruleset: RuleSet | None = None, interprocedural: bool = True):
    index = scan_path(case.path)
    return analyze_project(
        index,
        build_cfgs(index),
        ruleset=ruleset,
        interprocedural=interprocedural,
    )


def evaluate(
    cases: list[Case],
    ruleset: RuleSet | None = None,
    interprocedural: bool = True,
) -> tuple[Metrics, list[dict]]:
    metrics = Metrics()
    details: list[dict] = []
    started = time.perf_counter()

    for case in cases:
        findings = run_case(case, ruleset=ruleset, interprocedural=interprocedural)
        positives = [e for e in case.expected if e.get("should_report", True)]
        matched: set[int] = set()
        extras = []

        for finding in findings:
            hit = None
            for index, expectation in enumerate(case.expected):
                if not expectation.get("should_report", True):
                    continue
                if expectation["file"] != finding.file or expectation["line"] != finding.line:
                    continue
                if expectation.get("type") and expectation["type"] != finding.vuln_type:
                    continue
                hit = index
                break
            if hit is None:
                extras.append(finding)
            else:
                matched.add(hit)

        tp = len(matched)
        fn = len(positives) - tp
        fp = len(extras)
        metrics.tp += tp
        metrics.fp += fp
        metrics.fn += fn
        details.append(
            {
                "case": case.name,
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "matched": sorted(matched),
                "expected_vulnerable": bool(positives),
                "findings": [
                    {
                        "file": f.file,
                        "line": f.line,
                        "type": f.vuln_type,
                        "sink": f.sink,
                        "flow": f.flow,
                    }
                    for f in findings
                ],
            }
        )

    metrics.seconds = time.perf_counter() - started
    return metrics, details


def ablation(cases: list[Case]) -> dict:
    base = default_ruleset()
    full, _ = evaluate(cases)
    no_sanitizer, _ = evaluate(
        cases,
        ruleset=RuleSet(
            sources=base.sources,
            sinks=dict(base.sinks),
            sanitizers=(),
            origins=base.origins,
        ),
    )
    no_interproc, _ = evaluate(cases, interprocedural=False)
    return {
        "full": full.as_dict(),
        "no_sanitizer": no_sanitizer.as_dict(),
        "no_interprocedural": no_interproc.as_dict(),
    }


def type_breakdown(cases: list[Case], details: list[dict]) -> dict:
    """按漏洞类型统计（正例覆盖与误报来源）。"""
    stats: dict[str, dict[str, int]] = {}
    detail_map = {d["case"]: d for d in details}
    for case in cases:
        detail = detail_map[case.name]
        for index, expectation in enumerate(case.expected):
            if not expectation.get("should_report", True):
                continue
            vuln_type = expectation.get("type") or "UNKNOWN"
            bucket = stats.setdefault(vuln_type, {"tp": 0, "fn": 0, "fp": 0})
            matched = index in set(detail.get("matched", []))
            bucket["tp" if matched else "fn"] += 1
        for finding in detail["findings"]:
            if finding["type"] and finding["type"] not in stats:
                stats.setdefault(finding["type"], {"tp": 0, "fn": 0, "fp": 0})
    for case in cases:
        detail = detail_map[case.name]
        matched_lines = {
            (e["line"], e.get("type"))
            for e in case.expected
            if e.get("should_report", True)
        }
        for finding in detail["findings"]:
            key = (finding["line"], finding["type"])
            if key in matched_lines:
                continue
            bucket = stats.setdefault(finding["type"] or "UNKNOWN", {"tp": 0, "fn": 0, "fp": 0})
            bucket["fp"] += 1
    for bucket in stats.values():
        tp, fp, fn = bucket["tp"], bucket["fp"], bucket["fn"]
        bucket["precision"] = round(tp / (tp + fp), 4) if tp + fp else 1.0
        bucket["recall"] = round(tp / (tp + fn), 4) if tp + fn else 1.0
    return stats


def baseline_table(cases: list[Case]) -> dict:
    """可选的基线对比（Bandit / Semgrep）；未安装时标记 unavailable。"""
    from benchmarks.baselines import run_bandit, run_semgrep

    results: dict[str, dict] = {}
    for name, runner in (("bandit", run_bandit), ("semgrep", run_semgrep)):
        tp = fp = fn = 0
        available = False
        for case in cases:
            outcome = runner(case.path)
            if outcome is None:
                break
            available = True
            expected_vulnerable = any(
                e.get("should_report", True) for e in case.expected
            )
            detected = outcome["detected"]
            if expected_vulnerable and detected:
                tp += 1
            elif expected_vulnerable and not detected:
                fn += 1
            elif not expected_vulnerable and detected:
                fp += 1
        if not available:
            results[name] = {"available": False}
            continue
        precision = tp / (tp + fp) if tp + fp else 1.0
        recall = tp / (tp + fn) if tp + fn else 1.0
        results[name] = {
            "available": True,
            "case_tp": tp,
            "case_fp": fp,
            "case_fn": fn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
        }
    return results


def write_reports(out_dir: Path, payload: dict) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "summary.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    overall = payload["overall"]
    lines = [
        "# 基准评测结果",
        "",
        f"用例数：{payload['cases']}；耗时：{overall['seconds']}s",
        "",
        "## 总体指标（finding 级）",
        "",
        "| TP | FP | FN | Precision | Recall | F1 |",
        "| --- | --- | --- | --- | --- | --- |",
        f"| {overall['tp']} | {overall['fp']} | {overall['fn']} | "
        f"{overall['precision']} | {overall['recall']} | {overall['f1']} |",
        "",
        "## 按漏洞类型",
        "",
        "| 类型 | TP | FP | FN | Precision | Recall |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for name, bucket in sorted(payload["by_type"].items()):
        lines.append(
            f"| {name} | {bucket['tp']} | {bucket['fp']} | {bucket['fn']} | "
            f"{bucket['precision']} | {bucket['recall']} |"
        )

    if "ablation" in payload:
        lines += [
            "",
            "## 消融实验",
            "",
            "| 配置 | TP | FP | FN | Precision | Recall |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for name, bucket in payload["ablation"].items():
            lines.append(
                f"| {name} | {bucket['tp']} | {bucket['fp']} | {bucket['fn']} | "
                f"{bucket['precision']} | {bucket['recall']} |"
            )

    if "baselines" in payload:
        lines += [
            "",
            "## 基线工具（case 级）",
            "",
            "| 工具 | 可用 | Precision | Recall |",
            "| --- | --- | --- | --- |",
        ]
        for name, bucket in payload["baselines"].items():
            if not bucket.get("available"):
                lines.append(f"| {name} | 否 | - | - |")
            else:
                lines.append(
                    f"| {name} | 是 | {bucket['precision']} | {bucket['recall']} |"
                )

    lines += ["", "## 未匹配的用例", ""]
    mismatches = [
        d for d in payload["details"] if d["fp"] or d["fn"]
    ]
    if not mismatches:
        lines.append("无：所有用例的发现与标注一致。")
    for detail in mismatches:
        lines.append(
            f"- `{detail['case']}`：TP={detail['tp']} FP={detail['fp']} FN={detail['fn']}"
        )

    (out_dir / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PyTaint 基准评测")
    parser.add_argument("--cases", default=str(DEFAULT_CASES))
    parser.add_argument("--out-dir", default=str(DEFAULT_OUT))
    parser.add_argument("--min-recall", type=float, default=None)
    parser.add_argument("--ablation", action="store_true")
    parser.add_argument("--baselines", action="store_true")
    args = parser.parse_args(argv)

    cases = load_cases(args.cases)
    metrics, details = evaluate(cases)
    payload = {
        "cases": len(cases),
        "overall": metrics.as_dict(),
        "by_type": type_breakdown(cases, details),
        "details": details,
    }
    if args.ablation:
        payload["ablation"] = ablation(cases)
    if args.baselines:
        payload["baselines"] = baseline_table(cases)

    write_reports(Path(args.out_dir), payload)
    print(
        f"cases={len(cases)} precision={metrics.precision:.3f} "
        f"recall={metrics.recall:.3f} f1={metrics.f1:.3f}"
    )

    if args.min_recall is not None and metrics.recall < args.min_recall:
        print(
            f"recall {metrics.recall:.3f} 低于阈值 {args.min_recall}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
