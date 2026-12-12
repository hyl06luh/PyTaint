"""SARIF 2.1.0 输出（M4）。

用于GitHub Code Scanning 等消费方；每个发现映射为一条 result，
``hops`` 链映射为 ``codeFlows.threadFlows``。
"""

from __future__ import annotations

import json

from pytaint import __version__

__all__ = ["SARIF_VERSION", "build_sarif", "render_sarif"]

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_LEVELS = {"high": "error", "medium": "warning", "low": "note"}


def _uri(path: str) -> str:
    return path.replace("\\", "/")


def _line_of(site: str) -> int:
    try:
        return max(1, int(site.rsplit(":", 1)[-1]))
    except (ValueError, IndexError):
        return 1


def _location(site: str) -> dict:
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": _uri(site.rsplit(":", 1)[0])},
            "region": {"startLine": _line_of(site)},
        }
    }


def build_sarif(findings) -> dict:
    rules: dict[str, dict] = {}
    results: list[dict] = []

    for finding in findings:
        rule_id = finding.vuln_type
        level = _LEVELS.get(finding.severity, "warning")
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": f"{rule_id} ({finding.cwe})"},
                "defaultConfiguration": {"level": level},
                "properties": {"cwe": finding.cwe},
            },
        )

        result: dict = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": f"{finding.vuln_type} via {finding.sink}: {finding.flow}"},
            "locations": [_location(f"{finding.file}:{finding.line}")],
            "properties": {
                "severity": finding.severity,
                "cwe": finding.cwe,
                "source": finding.source_site,
                "sink": finding.sink,
            },
        }
        if finding.hops:
            result["codeFlows"] = [
                {
                    "threadFlows": [
                        {
                            "locations": [
                                {"location": _location(hop)} for hop in finding.hops
                            ]
                        }
                    ]
                }
            ]
        results.append(result)

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PyTaint",
                        "version": __version__,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def render_sarif(findings) -> str:
    return json.dumps(build_sarif(findings), ensure_ascii=False, indent=2)
