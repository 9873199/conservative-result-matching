"""Apply a :class:`MatchingReport` to live Semgrep result objects.

The annotation is non-destructive: no finding is removed or filtered. The
baseline outcome and reviewable reason are recorded under reserved metadata
keys that travel through the existing result serialization (including the
SARIF property bag via ``CliMatchExtra.metadata``), so the original alert
remains fully exportable.
"""

from __future__ import annotations

from typing import Dict
from typing import Sequence

from attrs import evolve

from semgrep.result_matching.matcher import MatchingReport
from semgrep.result_matching.model import MatchOutcome
from semgrep.result_matching.model import MatchResult
from semgrep.rule_match import RuleMatch

# Reserved, dotted metadata keys (dotted style matches the structured-logging
# and SARIF property-bag conventions used elsewhere in the CLI).
BASELINE_STATE_KEY = "semgrep.baseline.state"
BASELINE_REASON_KEY = "semgrep.baseline.reason"
BASELINE_ID_KEY = "semgrep.baseline.finding_id"


def report_by_match_based_id(
    report: MatchingReport,
) -> Dict[str, MatchResult]:
    """Index report outcomes by the current finding id."""
    return {result.current.finding_id: result for result in report.results}


def annotate_rule_matches(
    rule_matches: Sequence[RuleMatch],
    report: MatchingReport,
) -> Sequence[RuleMatch]:
    """Return copies of ``rule_matches`` carrying baseline metadata.

    Matches that have no corresponding report entry are returned untouched, so
    the operation never silently hides a finding.
    """
    by_id = {result.current.finding_id: result for result in report.results}
    ordered_results = list(report.results)
    annotated: list[RuleMatch] = []
    for position, match in enumerate(rule_matches):
        # Prefer an explicit id match; fall back to positional alignment,
        # which the pipeline guarantees when finding ids were disambiguated.
        result = by_id.get(match.match_based_id)
        if result is None and position < len(ordered_results):
            result = ordered_results[position]
        if result is None:
            annotated.append(match)
            continue
        metadata = dict(match.metadata)
        metadata[BASELINE_STATE_KEY] = result.outcome.value
        if result.reasons:
            metadata[BASELINE_REASON_KEY] = "; ".join(result.reasons)
        if result.baseline_finding_id is not None:
            metadata[BASELINE_ID_KEY] = result.baseline_finding_id
        annotated.append(evolve(match, metadata=metadata))
    return annotated


def is_suppressed_as_unchanged(match: RuleMatch) -> bool:
    """Whether a match represents an unchanged (already-known) finding."""
    return match.metadata.get(BASELINE_STATE_KEY) == MatchOutcome.UNCHANGED.value
