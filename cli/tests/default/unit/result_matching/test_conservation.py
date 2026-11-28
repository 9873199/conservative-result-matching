"""Explicit count-conservation and one-to-one invariant tests.

These tests exhaustively vary moves, copies, splits, merges and duplicate
snippets and assert that the matcher never loses a finding and never lets one
baseline finding suppress more than one current finding.
"""

from __future__ import annotations

import itertools

import pytest

from semgrep.result_matching.baseline import load_baseline
from semgrep.result_matching.matcher import match_results
from semgrep.result_matching.model import MatchOutcome
from tests.default.unit.result_matching.builders import REPO_ID
from tests.default.unit.result_matching.builders import SCAN_CONFIG
from tests.default.unit.result_matching.builders import baseline_document
from tests.default.unit.result_matching.builders import finding
from tests.default.unit.result_matching.builders import mapping


def _match(tmp_path, current, baseline_findings, source_mappings=None):
    baseline = load_baseline(
        baseline_document(baseline_findings, source_mappings=source_mappings),
        repository_id=REPO_ID,
        repo_root=tmp_path,
        current_scan_config=SCAN_CONFIG,
    )
    return match_results(current, baseline)


@pytest.mark.quick
def test_every_current_finding_appears_exactly_once(tmp_path):
    baseline = [finding("b1", path="a.py", start_line=10)]
    current = [finding(f"c{i}", path="a.py", start_line=10 + i) for i in range(6)]
    report = _match(tmp_path, current, baseline)
    emitted = [result.current.finding_id for result in report.results]
    assert sorted(emitted) == sorted(c.finding_id for c in current)
    assert len(emitted) == len(set(emitted)) == len(current)
    # At most one unchanged regardless of how many copies exist.
    assert report.counts["unchanged"] <= 1


@pytest.mark.quick
def test_consumed_baseline_never_exceeds_available(tmp_path):
    for n_baseline in range(1, 4):
        for n_current in range(1, 5):
            baseline = [
                finding(f"b{i}", path="a.py", start_line=10 + i)
                for i in range(n_baseline)
            ]
            current = [
                finding(f"c{j}", path="a.py", start_line=10 + j)
                for j in range(n_current)
            ]
            report = _match(tmp_path, current, baseline)
            assert report.conserves(n_current, n_baseline)
            assert len(report.consumed_baseline_ids) <= n_baseline
            assert (
                report.counts["unchanged"]
                == len(report.consumed_baseline_ids)
                <= min(n_baseline, n_current)
            )


@pytest.mark.quick
def test_split_and_merge_permutations_are_safe(tmp_path):
    baseline = [
        finding("b1", path="mono.py", start_line=1),
        finding("b2", path="mono.py", start_line=2),
    ]
    # Every choice of how the two baseline ranges map onto current findings.
    current = [
        finding("c1", path="part1.py", start_line=1),
        finding("c2", path="part2.py", start_line=1),
    ]
    for keep_b1, keep_b2 in itertools.product((True, False), repeat=2):
        mappings = []
        if keep_b1:
            mappings.append(
                mapping("mono.py", "part1.py", baseline_start=1, current_start=1)
            )
        if keep_b2:
            mappings.append(
                mapping("mono.py", "part2.py", baseline_start=2, current_start=1)
            )
        report = _match(tmp_path, current, baseline, mappings)
        assert report.conserves(2, 2)
        assert len(report.consumed_baseline_ids) <= 2
        for result in report.results:
            assert result.outcome in tuple(MatchOutcome)


@pytest.mark.quick
def test_total_outcome_counts_equal_input_count(tmp_path):
    baseline = [
        finding("b1", path="a.py", start_line=1),
        finding("b2", path="b.py", start_line=1, snippet="eval(two)"),
    ]
    current = [
        finding("c1", path="a.py", start_line=5),
        finding("c2", path="b.py", start_line=9, snippet="eval(two)"),
        finding("c3", path="c.py", start_line=1, snippet="eval(three)"),
    ]
    report = _match(tmp_path, current, baseline)
    assert sum(report.counts.values()) == len(current)
    assert report.counts["unchanged"] == 2
    assert report.counts["new"] == 1
    assert report.conserves(len(current), len(baseline))
