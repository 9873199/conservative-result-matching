"""Permutation tests for the conservative one-to-one result matcher.

Each scenario builds synthetic baseline/current findings and asserts both the
assigned outcome and the count-conservation invariants. No engine or network
access is involved.
"""

from __future__ import annotations

import pytest

from semgrep.result_matching.baseline import load_baseline
from semgrep.result_matching.matcher import match_results
from semgrep.result_matching.model import MatchOutcome
from tests.default.unit.result_matching.builders import REPO_ID
from tests.default.unit.result_matching.builders import SCAN_CONFIG
from tests.default.unit.result_matching.builders import baseline_document
from tests.default.unit.result_matching.builders import finding
from tests.default.unit.result_matching.builders import mapping
from tests.default.unit.result_matching.builders import rule_raw


def _run(tmp_path, current, baseline_findings, source_mappings=None):
    document = baseline_document(baseline_findings, source_mappings=source_mappings)
    baseline = load_baseline(
        document,
        repository_id=REPO_ID,
        repo_root=tmp_path,
        current_scan_config=SCAN_CONFIG,
    )
    report = match_results(current, baseline)
    assert report.conserves(len(current), len(baseline_findings))
    return report


def _by_id(report):
    return {result.current.finding_id: result for result in report.results}


@pytest.mark.quick
def test_in_place_line_shift_same_file_is_unchanged(tmp_path):
    baseline = [finding("b1", path="a.py", start_line=10)]
    current = [finding("c1", path="a.py", start_line=42)]
    report = _run(tmp_path, current, baseline)
    result = _by_id(report)["c1"]
    assert result.outcome is MatchOutcome.UNCHANGED
    assert result.baseline_finding_id == "b1"
    assert report.counts == {"unchanged": 1, "new": 0, "needs-review": 0}


@pytest.mark.quick
def test_formatting_only_change_is_unchanged(tmp_path):
    baseline = [finding("b1", path="a.py", snippet="eval(user_input)")]
    current = [
        finding(
            "c1",
            path="a.py",
            snippet="    eval( user_input )  # nosemgrep\n",
            start_line=11,
        )
    ]
    report = _run(tmp_path, current, baseline)
    assert _by_id(report)["c1"].outcome is MatchOutcome.UNCHANGED


@pytest.mark.quick
def test_rename_linked_by_explicit_mapping_is_unchanged(tmp_path):
    baseline = [finding("b1", path="old/app.py", start_line=10)]
    current = [finding("c1", path="new/app.py", start_line=20)]
    source_mappings = [
        mapping(
            "old/app.py",
            "new/app.py",
            baseline_start=10,
            current_start=20,
            kind="rename",
        )
    ]
    report = _run(tmp_path, current, baseline, source_mappings)
    result = _by_id(report)["c1"]
    assert result.outcome is MatchOutcome.UNCHANGED
    assert result.baseline_finding_id == "b1"


@pytest.mark.quick
def test_rename_without_mapping_is_new_not_global_text_match(tmp_path):
    # Identical snippet in a different file, but NO explicit source mapping:
    # a normalized-text hash must not reach across files to suppress it.
    baseline = [finding("b1", path="old/app.py", start_line=10)]
    current = [finding("c1", path="new/app.py", start_line=10)]
    report = _run(tmp_path, current, baseline)
    result = _by_id(report)["c1"]
    assert result.outcome is MatchOutcome.NEW
    assert result.baseline_finding_id is None


@pytest.mark.quick
def test_copied_snippet_one_baseline_two_current_keeps_one_new(tmp_path):
    # The same code now appears twice in the same file. Only ONE current
    # finding may consume the single baseline finding; the other stays visible.
    baseline = [finding("b1", path="a.py", start_line=10)]
    current = [
        finding("c1", path="a.py", start_line=10),
        finding("c2", path="a.py", start_line=30),
    ]
    report = _run(tmp_path, current, baseline)
    by_id = _by_id(report)
    outcomes = {by_id["c1"].outcome, by_id["c2"].outcome}
    # At most one unchanged, the other must remain visible.
    assert sum(1 for r in report.results if r.is_unchanged) == 1
    assert MatchOutcome.UNCHANGED in outcomes
    visible = [r for r in report.results if r.outcome is not MatchOutcome.UNCHANGED]
    assert len(visible) == 1
    assert visible[0].outcome in (
        MatchOutcome.NEW,
        MatchOutcome.NEEDS_REVIEW,
    )
    # The single baseline finding is consumed at most once.
    assert len(report.consumed_baseline_ids) == 1
    assert report.counts["unchanged"] == 1


@pytest.mark.quick
def test_duplicate_snippets_two_and_two_stay_one_to_one(tmp_path):
    baseline = [
        finding("b1", path="a.py", start_line=10),
        finding("b2", path="a.py", start_line=20),
    ]
    current = [
        finding("c1", path="a.py", start_line=10),
        finding("c2", path="a.py", start_line=20),
    ]
    report = _run(tmp_path, current, baseline)
    assert report.counts["unchanged"] == 2
    assert len(report.consumed_baseline_ids) == 2


@pytest.mark.quick
def test_rule_content_change_same_id_is_needs_review(tmp_path):
    changed_rule = rule_raw("rule.eval", pattern="exec($X)")
    baseline = [finding("b1", path="a.py", start_line=10)]
    current = [
        finding(
            "c1",
            path="a.py",
            start_line=10,
            snippet="exec(user_input)",
            rule=changed_rule,
        )
    ]
    report = _run(tmp_path, current, baseline)
    result = _by_id(report)["c1"]
    # Same id but different rule semantics -> never silently unchanged.
    assert result.outcome is MatchOutcome.NEEDS_REVIEW
    assert result.baseline_finding_id is None
    assert any("semantic content changed" in reason for reason in result.reasons)


@pytest.mark.quick
def test_rule_rename_same_semantics_matches_via_mapping(tmp_path):
    renamed = rule_raw("rule.eval-renamed", pattern="eval($X)")
    baseline = [finding("b1", rule_id="rule.eval", path="a.py", start_line=10)]
    current = [
        finding(
            "c1",
            rule_id="rule.eval-renamed",
            rule=renamed,
            path="a.py",
            start_line=10,
        )
    ]
    report = _run(tmp_path, current, baseline)
    # Same semantics, same file, equivalent snippet -> unchanged despite rename.
    assert _by_id(report)["c1"].outcome is MatchOutcome.UNCHANGED


@pytest.mark.quick
def test_file_split_one_baseline_many_current_is_conservative(tmp_path):
    baseline = [finding("b1", path="mono.py", start_line=10)]
    current = [
        finding("c1", path="part1.py", start_line=5),
        finding("c2", path="part2.py", start_line=7),
    ]
    # Both pieces claim a mapping back to the same baseline range.
    source_mappings = [
        mapping("mono.py", "part1.py", baseline_start=10, current_start=5),
        mapping("mono.py", "part2.py", baseline_start=10, current_start=7),
    ]
    report = _run(tmp_path, current, baseline, source_mappings)
    assert report.counts["unchanged"] <= 1
    # The single baseline cannot suppress both current findings.
    assert len(report.consumed_baseline_ids) <= 1
    assert len(report.results) == 2


@pytest.mark.quick
def test_file_merge_many_baseline_one_current_is_needs_review(tmp_path):
    baseline = [
        finding("b1", path="a.py", start_line=10),
        finding("b2", path="b.py", start_line=3),
    ]
    current = [finding("c1", path="merged.py", start_line=8)]
    source_mappings = [
        mapping("a.py", "merged.py", baseline_start=10, current_start=8),
        mapping("b.py", "merged.py", baseline_start=3, current_start=8),
    ]
    report = _run(tmp_path, current, baseline, source_mappings)
    result = _by_id(report)["c1"]
    # Two plausible baseline candidates -> ambiguous, do not auto-suppress.
    assert result.outcome is MatchOutcome.NEEDS_REVIEW
    assert result.baseline_finding_id is None
    assert any("multiple baseline candidates" in r for r in result.reasons)


@pytest.mark.quick
def test_multiple_rules_same_location_one_to_one_per_rule(tmp_path):
    rule_two = rule_raw("rule.two", pattern="exec($X)")
    baseline = [
        finding("b1", rule_id="rule.eval", path="a.py", start_line=10),
        finding(
            "b2",
            rule_id="rule.two",
            rule=rule_two,
            path="a.py",
            start_line=10,
            snippet="exec(user_input)",
        ),
    ]
    current = [
        finding("c1", rule_id="rule.eval", path="a.py", start_line=10),
        finding(
            "c2",
            rule_id="rule.two",
            rule=rule_two,
            path="a.py",
            start_line=10,
            snippet="exec(user_input)",
        ),
    ]
    report = _run(tmp_path, current, baseline)
    by_id = _by_id(report)
    assert by_id["c1"].outcome is MatchOutcome.UNCHANGED
    assert by_id["c2"].outcome is MatchOutcome.UNCHANGED
    assert by_id["c1"].baseline_finding_id == "b1"
    assert by_id["c2"].baseline_finding_id == "b2"


@pytest.mark.quick
def test_brand_new_code_is_new_and_baseline_left_unmatched(tmp_path):
    baseline = [finding("b1", path="a.py", start_line=10)]
    current = [
        finding("c1", path="a.py", start_line=10),
        finding("c2", path="a.py", start_line=99, snippet="eval(brand_new)"),
    ]
    report = _run(tmp_path, current, baseline)
    by_id = _by_id(report)
    assert by_id["c1"].outcome is MatchOutcome.UNCHANGED
    assert by_id["c2"].outcome is MatchOutcome.NEW
    assert report.unmatched_baseline_ids == ()


@pytest.mark.quick
def test_removed_baseline_finding_is_reported_unmatched(tmp_path):
    baseline = [
        finding("b1", path="a.py", start_line=10),
        finding("b2", path="a.py", start_line=40, snippet="eval(gone)"),
    ]
    current = [finding("c1", path="a.py", start_line=10)]
    report = _run(tmp_path, current, baseline)
    assert _by_id(report)["c1"].outcome is MatchOutcome.UNCHANGED
    assert report.unmatched_baseline_ids == ("b2",)


@pytest.mark.quick
def test_no_baseline_findings_all_new(tmp_path):
    current = [finding("c1"), finding("c2", start_line=30)]
    report = _run(tmp_path, current, [])
    assert report.counts == {"unchanged": 0, "new": 2, "needs-review": 0}
    assert all(r.baseline_finding_id is None for r in report.results)


@pytest.mark.quick
def test_explicit_mapping_but_changed_code_is_not_unchanged(tmp_path):
    baseline = [finding("b1", path="old.py", start_line=10, snippet="eval(a)")]
    current = [
        finding("c1", path="new.py", start_line=20, snippet="eval( totally_different )")
    ]
    source_mappings = [mapping("old.py", "new.py", baseline_start=10, current_start=20)]
    report = _run(tmp_path, current, baseline, source_mappings)
    result = _by_id(report)["c1"]
    assert result.outcome is not MatchOutcome.UNCHANGED
    assert result.baseline_finding_id is None
