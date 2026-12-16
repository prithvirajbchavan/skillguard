"""SARIF 2.1.0 output, for GitHub code scanning."""

from __future__ import annotations

import json
import posixpath
from typing import Any

from ..detectors.base import all_rules
from ..models import ScanResult, Severity

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.5",
}


def to_sarif_dict(result: ScanResult) -> dict[str, Any]:
    rules = all_rules()
    index = {r.id: i for i, r in enumerate(rules)}
    base = result.base_path
    results = []
    for f in result.findings:
        uri = posixpath.normpath(posixpath.join(base, f.file)) if base else f.file
        if uri.startswith("./"):
            uri = uri[2:]
        results.append(
            {
                "ruleId": f.rule_id,
                "ruleIndex": index.get(f.rule_id, -1),
                "level": LEVEL[f.severity],
                "message": {"text": f"{f.title}: {f.explanation} Evidence: {f.evidence}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(f.line or 1, 1)},
                        }
                    }
                ],
                "properties": {"severity": f.severity.label, "category": f.category},
            }
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "skillguard",
                        "version": result.version,
                        "informationUri": "https://github.com/prithvirajbchavan/skillguard",
                        "rules": [
                            {
                                "id": r.id,
                                "name": r.title.replace(" ", ""),
                                "shortDescription": {"text": r.title},
                                "fullDescription": {"text": r.description},
                                "help": {"text": f"{r.description}\n\nHow to fix: {r.remediation}"},
                                "defaultConfiguration": {"level": LEVEL[r.severity]},
                                "properties": {
                                    "tags": ["security", r.category],
                                    "security-severity": SECURITY_SEVERITY[r.severity],
                                },
                            }
                            for r in rules
                        ],
                    }
                },
                "results": results,
                "invocations": [{"executionSuccessful": True}],
                "properties": {"verdict": result.verdict, "riskScore": result.score},
            }
        ],
    }


def to_sarif_multi_dict(results: list[ScanResult]) -> dict[str, Any]:
    """One SARIF run holding the findings of several scans (used by --recursive)."""
    if not results:
        return to_sarif_dict(
            ScanResult("(none)", "skill", [], 0, "PASS", {}, __import__("skillguard").__version__)
        )
    doc = to_sarif_dict(results[0])
    run = doc["runs"][0]
    for r in results[1:]:
        run["results"].extend(to_sarif_dict(r)["runs"][0]["results"])
    order = {"PASS": 0, "REVIEW": 1, "BLOCK": 2}
    run["properties"] = {
        "verdict": max((r.verdict for r in results), key=order.get),
        "riskScore": max(r.score for r in results),
        "skillsScanned": len(results),
    }
    return doc


def to_sarif(result: ScanResult | list[ScanResult]) -> str:
    doc = to_sarif_multi_dict(result) if isinstance(result, list) else to_sarif_dict(result)
    return json.dumps(doc, indent=2, ensure_ascii=False)
