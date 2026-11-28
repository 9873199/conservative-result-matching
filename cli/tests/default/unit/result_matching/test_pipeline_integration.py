"""End-to-end tests for the baseline overlay using real RuleMatch objects.

A small on-disk source tree is created under the pytest temporary directory so
the full Rule/RuleMatch -> authorization -> matching -> annotation -> SARIF
path runs without the engine or any network access.
"""

from __future__ import annotations

import json

import pytest

import semgrep.semgrep_interfaces.semgrep_output_v1 as out
from semgrep.result_matching.annotate import BASELINE_STATE_KEY
from semgrep.result_matching.exceptions import BaselineAuthorizationError
from semgrep.result_matching.pipeline import apply_baseline_results
from semgrep.result_matching.pipeline import repository_identity
from semgrep.result_matching.sarif_baseline import annotate_sarif
from semgrep.rule import Rule
from semgrep.rule_match import RuleMatch

SCAN_CONFIG = {"configs": ["r/test.yaml"], "severity": None}


def _rule():
    return Rule.from_json(
        {
            "id": "rule.eval",
            "pattern": "eval($X)",
            "languages": ["python"],
            "severity": "ERROR",
            "message": "avoid eval",
        }
    )


def _match(rule_id, path, line):
    return RuleMatch(
        message="avoid eval",
        severity=out.MatchSeverity(out.Error()),
        match=out.CoreMatch(
            check_id=out.RuleId(rule_id),
            path=out.Fpath(path),
            start=out.Position(line, 4, line * 5),
            end=out.Position(line, 18, line * 5 + 14),
            extra=out.CoreMatchExtra(
                metavars=out.Metavars({}),
                engine_kind=out.EngineOfFinding(out.OSS()),
                is_ignored=False,
            ),
        ),
        metadata={},
    )


def _baseline_finding(finding_id, path, line):
    return {
        "finding_id": finding_id,
        "rule_id": "rule.eval",
        "rule": {
            "id": "rule.eval",
            "pattern": "eval($X)",
            "languages": ["python"],
            "severity": "ERROR",
            "message": "avoid eval",
        },
        "path": path,
        "start": {"line": line, "col": 4},
        "end": {"line": line, "col": 18},
        "snippet": "eval(user_input)",
        "context": "eval(user_input)",
    }


def _baseline_file(tmp_path, repo_id, *, findings):
    payload = {
        "format_version": "1.0",
        "repository_id": repo_id,
        "scan_config": SCAN_CONFIG,
        "findings": findings,
        "source_mappings": [],
    }
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _write_source(tmp_path, monkeypatch, content):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "src" / "app.py").write_text(content, encoding="utf-8")


@pytest.mark.quick
def test_pipeline_annotates_without_dropping_findings(tmp_path, monkeypatch):
    _write_source(tmp_path, monkeypatch, "eval(user_input)\neval(brand_new)\n")
    rule = _rule()
    current_map = {
        rule: [
            _match("rule.eval", "src/app.py", 1),
            _match("rule.eval", "src/app.py", 2),
        ]
    }
    baseline_path = _baseline_file(
        tmp_path,
        repository_identity(tmp_path),
        findings=[_baseline_finding("b1", "src/app.py", 1)],
    )

    annotated_map, report = apply_baseline_results(
        matches_by_rule=current_map,
        baseline_path=baseline_path,
        repo_root=tmp_path,
        current_scan_config=SCAN_CONFIG,
    )

    matches = list(annotated_map.values())[0]
    assert len(matches) == 2  # nothing dropped
    states = {match.metadata[BASELINE_STATE_KEY] for match in matches}
    # Both reads return identical single-line snippets; with one baseline
    # finding and two identical current findings, exactly one is unchanged and
    # the duplicate copy remains visible (new or needs-review), never dropped.
    assert report.counts["unchanged"] == 1
    assert len(matches) == 2
    assert "unchanged" in states
    assert sum(report.counts.values()) == 2


@pytest.mark.quick
def test_pipeline_foreign_baseline_is_rejected(tmp_path, monkeypatch):
    _write_source(tmp_path, monkeypatch, "eval(user_input)\n")
    rule = _rule()
    current_map = {rule: [_match("rule.eval", "src/app.py", 1)]}
    baseline_path = _baseline_file(
        tmp_path,
        "sha256:different-repo",
        findings=[_baseline_finding("b1", "src/app.py", 1)],
    )
    with pytest.raises(BaselineAuthorizationError):
        apply_baseline_results(
            matches_by_rule=current_map,
            baseline_path=baseline_path,
            repo_root=tmp_path,
            current_scan_config=SCAN_CONFIG,
        )


@pytest.mark.quick
def test_pipeline_then_sarif_roundtrip(tmp_path, monkeypatch):
    _write_source(tmp_path, monkeypatch, "eval(user_input)\n")
    rule = _rule()
    current_map = {rule: [_match("rule.eval", "src/app.py", 1)]}
    baseline_path = _baseline_file(
        tmp_path,
        repository_identity(tmp_path),
        findings=[_baseline_finding("b1", "src/app.py", 1)],
    )
    annotated_map, report = apply_baseline_results(
        matches_by_rule=current_map,
        baseline_path=baseline_path,
        repo_root=tmp_path,
        current_scan_config=SCAN_CONFIG,
    )
    match = list(annotated_map.values())[0][0]

    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Semgrep OSS", "rules": []}},
                "results": [
                    {
                        "ruleId": "rule.eval",
                        "message": {"text": "avoid eval"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/app.py"},
                                    "region": {"startLine": 1, "endLine": 1},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    annotated = json.loads(annotate_sarif(json.dumps(sarif), report.results))
    result = annotated["runs"][0]["results"][0]
    assert result["baselineState"] == "unchanged"
    # The original alert content is still fully present.
    assert result["ruleId"] == "rule.eval"
    assert match.metadata[BASELINE_STATE_KEY] == "unchanged"
