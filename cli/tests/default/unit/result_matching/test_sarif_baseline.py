"""Tests for applying baseline state onto a rendered SARIF document."""

from __future__ import annotations

import json

import pytest

from semgrep.result_matching.matcher import match_results
from semgrep.result_matching.model import MatchOutcome
from semgrep.result_matching.sarif_baseline import BASELINE_PROPERTY_KEY
from semgrep.result_matching.sarif_baseline import BASELINE_REASON_KEY
from semgrep.result_matching.sarif_baseline import annotate_sarif
from semgrep.result_matching.baseline import load_baseline
from tests.default.unit.result_matching.builders import REPO_ID
from tests.default.unit.result_matching.builders import SCAN_CONFIG
from tests.default.unit.result_matching.builders import baseline_document
from tests.default.unit.result_matching.builders import finding


def _sarif(results):
    return {
        "version": "2.1.0",
        "$schema": "https://example/sarif-schema-2.1.0.json",
        "runs": [
            {
                "tool": {"driver": {"name": "Semgrep OSS", "rules": []}},
                "results": results,
            }
        ],
    }


def _result(rule_id, uri, line):
    return {
        "ruleId": rule_id,
        "message": {"text": "bad"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": line, "endLine": line},
                }
            }
        ],
    }


@pytest.mark.quick
def test_unchanged_and_new_get_native_baseline_state(tmp_path):
    baseline = load_baseline(
        baseline_document([finding("b1", path="a.py", start_line=10)]),
        repository_id=REPO_ID,
        repo_root=tmp_path,
        current_scan_config=SCAN_CONFIG,
    )
    current = [
        finding("c1", path="a.py", start_line=10),
        finding("c2", path="a.py", start_line=80, snippet="eval(other)"),
    ]
    report = match_results(current, baseline)

    sarif = _sarif(
        [
            _result("rule.eval", "a.py", 10),
            _result("rule.eval", "a.py", 80),
        ]
    )
    annotated = json.loads(annotate_sarif(json.dumps(sarif), report.results))
    results = annotated["runs"][0]["results"]
    by_line = {
        r["locations"][0]["physicalLocation"]["region"]["startLine"]: r for r in results
    }

    assert by_line[10]["baselineState"] == "unchanged"
    assert by_line[10]["properties"][BASELINE_PROPERTY_KEY] == "unchanged"
    assert by_line[80]["baselineState"] == "new"
    assert by_line[80]["properties"][BASELINE_PROPERTY_KEY] == "new"


@pytest.mark.quick
def test_needs_review_uses_property_bag_and_keeps_visible(tmp_path):
    changed_rule = {
        "id": "rule.eval",
        "languages": ["python"],
        "severity": "ERROR",
        "message": "bad",
        "pattern": "exec($X)",
    }
    baseline = load_baseline(
        baseline_document([finding("b1", path="a.py", start_line=10)]),
        repository_id=REPO_ID,
        repo_root=tmp_path,
        current_scan_config=SCAN_CONFIG,
    )
    current = [
        finding(
            "c1",
            path="a.py",
            start_line=10,
            snippet="exec(x)",
            rule=changed_rule,
        )
    ]
    report = match_results(current, baseline)
    assert report.results[0].outcome is MatchOutcome.NEEDS_REVIEW

    sarif = _sarif([_result("rule.eval", "a.py", 10)])
    annotated = json.loads(annotate_sarif(json.dumps(sarif), report.results))
    result = annotated["runs"][0]["results"][0]

    # No standard SARIF state for needs-review; property bag carries it and the
    # result is retained (not dropped).
    assert result["properties"][BASELINE_PROPERTY_KEY] == "needs-review"
    assert "semantic content changed" in result["properties"][BASELINE_REASON_KEY]
    assert result.get("baselineState") == "new"


@pytest.mark.quick
def test_unmatched_sarif_result_is_left_untouched(tmp_path):
    baseline = load_baseline(
        baseline_document([finding("b1", path="a.py", start_line=10)]),
        repository_id=REPO_ID,
        repo_root=tmp_path,
        current_scan_config=SCAN_CONFIG,
    )
    current = [finding("c1", path="a.py", start_line=10)]
    report = match_results(current, baseline)

    orphan = _result("rule.eval", "a.py", 999)
    sarif = _sarif([_result("rule.eval", "a.py", 10), orphan])
    annotated = json.loads(annotate_sarif(json.dumps(sarif), report.results))
    results = annotated["runs"][0]["results"]
    orphan_after = next(
        r
        for r in results
        if r["locations"][0]["physicalLocation"]["region"]["startLine"] == 999
    )
    assert "baselineState" not in orphan_after
    assert "properties" not in orphan_after


@pytest.mark.quick
def test_annotation_never_removes_results(tmp_path):
    baseline = load_baseline(
        baseline_document([]),
        repository_id=REPO_ID,
        repo_root=tmp_path,
        current_scan_config=SCAN_CONFIG,
    )
    current = [finding("c1"), finding("c2", start_line=20)]
    report = match_results(current, baseline)
    sarif = _sarif(
        [_result("rule.eval", "src/app.py", 10), _result("rule.eval", "src/app.py", 20)]
    )
    annotated = json.loads(annotate_sarif(json.dumps(sarif), report.results))
    assert len(annotated["runs"][0]["results"]) == 2


@pytest.mark.quick
def test_non_sarif_document_raises():
    with pytest.raises(ValueError, match="SARIF"):
        annotate_sarif(json.dumps({"hello": "world"}), [])
