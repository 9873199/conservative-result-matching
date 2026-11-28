"""Opt-in orchestration that overlays a baseline onto current scan results.

This is the single entry point used by the CLI. It keeps the default scan
semantics unchanged: when no baseline document is supplied the function is a
no-op. When supplied, the baseline is strictly authorized (a foreign,
malformed or incompatible document raises rather than degrading to loose
matching), findings are matched one-to-one, and the current result objects
are annotated without any being dropped.

The function never performs network or cloud calls and only reads files
inside ``repo_root``.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any
from typing import Mapping
from typing import Optional
from typing import Sequence
from typing import Tuple

from semgrep.result_matching.adapters import flatten_rule_match_map
from semgrep.result_matching.annotate import annotate_rule_matches
from semgrep.result_matching.baseline import load_baseline_file
from semgrep.result_matching.matcher import MatchingReport
from semgrep.result_matching.matcher import match_results
from semgrep.rule import Rule
from semgrep.rule_match import RuleMatch
from semgrep.rule_match import RuleMatchMap


def repository_identity(repo_root: Path) -> str:
    """Derive a stable repository identity from its absolute location.

    A content-addressed identity (e.g. a git remote URL hash) can be supplied by
    callers that have richer context; this default is deterministic for a given
    checkout and sufficient to reject a baseline produced for another path.
    """
    normalized = str(repo_root.resolve()).replace("\\", "/").rstrip("/")
    return "sha256:" + hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _flatten(
    matches_by_rule: Mapping[Rule, Sequence[RuleMatch]],
) -> Tuple[RuleMatch, ...]:
    ordered: list[RuleMatch] = []
    for _rule, matches in matches_by_rule.items():
        for match in matches:
            ordered.append(match)
    return tuple(ordered)


def apply_baseline_results(
    *,
    matches_by_rule: RuleMatchMap,
    baseline_path: Path,
    repo_root: Path,
    current_scan_config: Any,
) -> Tuple[RuleMatchMap, MatchingReport]:
    """Authorize and apply a baseline, returning annotated match maps.

    The returned :class:`RuleMatchMap` preserves every current finding; only
    baseline metadata is added. Authorization failures propagate as
    :class:`semgrep.error.SemgrepError` subclasses and are not swallowed.
    """
    baseline = load_baseline_file(
        baseline_path,
        repository_id=repository_identity(repo_root),
        repo_root=repo_root,
        current_scan_config=current_scan_config,
    )
    flat_matches = _flatten(matches_by_rule)
    current_records = list(
        flatten_rule_match_map(
            matches_by_rule,
            repo_root=repo_root,
            scan_config=current_scan_config,
        )
    )
    report = match_results(current_records, baseline)

    annotated_flat = annotate_rule_matches(flat_matches, report)
    annotated_iter = iter(annotated_flat)
    annotated_map: RuleMatchMap = {}
    for rule, matches in matches_by_rule.items():
        annotated_map[rule] = [next(annotated_iter) for _ in matches]
    return annotated_map, report


def baseline_state_summary(report: Optional[MatchingReport]) -> Mapping[str, int]:
    """Compact count summary suitable for structured logging."""
    if report is None:
        return {}
    return dict(report.counts)
