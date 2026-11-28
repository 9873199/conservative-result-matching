"""Conservative one-to-one matching of current findings against a baseline.

The matcher never searches the whole repository by text hash. A current
finding can be declared ``unchanged`` only when *all* of the following hold:

1. The rule semantic digests are identical (same id + changed body fails).
2. A provable code correspondence exists, supplied either by an explicit
   :class:`SourceMapping` or, for an in-place move inside the very same file,
   by path identity plus an equivalent normalized snippet.
3. The matched snippets are equivalent modulo ordinary formatting.
4. The correspondence is unambiguous and one-to-one.

Whenever any condition cannot be proven, the finding stays visible as ``new``
or ``needs_review`` with a concrete, reviewable reason. A single baseline
finding can never suppress more than one current finding.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict
from typing import List
from typing import Optional
from typing import Sequence
from typing import Set
from typing import Tuple

from semgrep.result_matching.model import BaselineRecord
from semgrep.result_matching.model import FindingRecord
from semgrep.result_matching.model import MatchOutcome
from semgrep.result_matching.model import MatchResult
from semgrep.result_matching.model import SourceMapping
from semgrep.result_matching.normalization import snippets_equivalent
from semgrep.result_matching.source_mapping import SourceMapIndex
from semgrep.result_matching.source_mapping import _ranges_overlap


@dataclass(frozen=True)
class _Edge:
    current: FindingRecord
    baseline: FindingRecord
    via_mapping: Optional[SourceMapping]


@dataclass(frozen=True)
class MatchingReport:
    """Outcome of matching one full scan against an authorized baseline.

    ``results`` covers every current finding exactly once, so the counts are
    conserved. ``consumed_baseline_ids`` lists baseline findings that were
    matched (each at most once); ``unmatched_baseline_ids`` lists baseline
    findings that no longer have a current counterpart.
    """

    results: Tuple[MatchResult, ...]
    consumed_baseline_ids: Tuple[str, ...]
    unmatched_baseline_ids: Tuple[str, ...]

    @property
    def counts(self) -> Dict[str, int]:
        counts = {outcome.value: 0 for outcome in MatchOutcome}
        for result in self.results:
            counts[result.outcome.value] += 1
        return counts

    def conserves(self, current_count: int, baseline_count: int) -> bool:
        """Check count conservation and one-to-one invariants."""
        if len(self.results) != current_count:
            return False
        if len(set(self.consumed_baseline_ids)) != len(self.consumed_baseline_ids):
            return False
        if len(self.consumed_baseline_ids) > baseline_count:
            return False
        total = sum(self.counts.values())
        return total == current_count


def _explicit_candidates(
    current: FindingRecord,
    baseline_by_id: Dict[str, FindingRecord],
    index: SourceMapIndex,
) -> List[_Edge]:
    edges: List[_Edge] = []
    for mapping in index.mappings_for_current(current):
        for baseline in baseline_by_id.values():
            if baseline.rule_semantic_digest != current.rule_semantic_digest:
                continue
            if baseline.path != mapping.baseline.path:
                continue
            if not _ranges_overlap(baseline.range, mapping.baseline):
                continue
            edges.append(_Edge(current, baseline, mapping))
    return edges


def _same_file_candidates(
    current: FindingRecord, baseline_findings: Sequence[FindingRecord]
) -> List[_Edge]:
    """Restricted in-place move evidence; never a cross-file global lookup."""
    edges: List[_Edge] = []
    for baseline in baseline_findings:
        if baseline.path != current.path:
            continue
        if baseline.rule_semantic_digest != current.rule_semantic_digest:
            continue
        if not snippets_equivalent(baseline.snippet, current.snippet):
            continue
        edges.append(_Edge(current, baseline, None))
    return edges


def _rule_modified(
    current: FindingRecord, baseline_findings: Sequence[FindingRecord]
) -> bool:
    return any(
        baseline.rule_id == current.rule_id
        and baseline.rule_semantic_digest != current.rule_semantic_digest
        for baseline in baseline_findings
    )


def match_results(
    current_findings: Sequence[FindingRecord],
    baseline: BaselineRecord,
) -> MatchingReport:
    """Match current findings to baseline findings, conservatively.

    See module docstring for the proof requirements. The function is pure and
    performs no I/O.
    """
    index = SourceMapIndex(baseline.source_mappings)
    baseline_by_id: Dict[str, FindingRecord] = {
        record.finding_id: record for record in baseline.findings
    }

    # Build the candidate bipartite graph. Only edges whose snippets are
    # provably equivalent modulo formatting can ever suppress a finding.
    edges_by_current: Dict[str, List[_Edge]] = {}
    all_edges: List[_Edge] = []
    for current in current_findings:
        explicit = _explicit_candidates(current, baseline_by_id, index)
        same_file = _same_file_candidates(current, baseline.findings)

        # Deduplicate while preferring explicit-mapping evidence.
        merged: Dict[str, _Edge] = {}
        for edge in [*same_file, *explicit]:
            existing = merged.get(edge.baseline.finding_id)
            if existing is None or (existing.via_mapping is None and edge.via_mapping):
                merged[edge.baseline.finding_id] = edge
        confirmed = [
            edge
            for edge in merged.values()
            if snippets_equivalent(edge.current.snippet, edge.baseline.snippet)
        ]
        edges_by_current[current.finding_id] = confirmed
        all_edges.extend(confirmed)

    # Partition the graph into connected components so that any ambiguity
    # contaminates only the findings involved; an isolated 1:1 edge elsewhere
    # can still be resolved confidently.
    components = _connected_components(current_findings, all_edges)

    results: List[MatchResult] = []
    consumed: Set[str] = set()
    for component in components:
        component_edges = [
            edge for edge in all_edges if edge.current.finding_id in component
        ]
        chosen_edges, unmatched_current_ids = _resolve_component(
            component, component_edges
        )

        if chosen_edges is None:
            # Genuinely ambiguous (e.g. several baseline candidates for one
            # current finding): hold every finding in the component for review.
            for current_id in sorted(component):
                current = next(
                    c for c in current_findings if c.finding_id == current_id
                )
                candidates = edges_by_current[current_id]
                results.append(
                    MatchResult(
                        current=current,
                        outcome=MatchOutcome.NEEDS_REVIEW,
                        reasons=tuple(
                            _ambiguity_reasons(current, candidates, component_edges)
                        ),
                    )
                )
            continue

        for chosen in chosen_edges:
            consumed.add(chosen.baseline.finding_id)
            results.append(
                MatchResult(
                    current=chosen.current,
                    outcome=MatchOutcome.UNCHANGED,
                    reasons=(_unchanged_reason(chosen),),
                    baseline_finding_id=chosen.baseline.finding_id,
                )
            )
        # Extra current findings with no baseline counterpart (copies/split
        # survivors) are reported as new; a single baseline never suppresses
        # more than one current finding.
        for current_id in sorted(unmatched_current_ids):
            current = next(c for c in current_findings if c.finding_id == current_id)
            candidates = edges_by_current[current_id]
            results.append(
                MatchResult(
                    current=current,
                    outcome=MatchOutcome.NEW,
                    reasons=(
                        "new: more current findings than baseline findings for "
                        "this code; the unmatched copy cannot be proven to be a "
                        "pre-existing finding",
                        *_ambiguity_reasons(current, candidates, component_edges),
                    ),
                )
            )

    # Findings with no candidate edge at all are new (or needs-review when a
    # same-id rule changed semantics).
    matched_current_ids = {result.current.finding_id for result in results}
    for current in current_findings:
        if current.finding_id in matched_current_ids:
            continue
        candidates = edges_by_current[current.finding_id]
        results.append(
            MatchResult(
                current=current,
                outcome=(
                    MatchOutcome.NEEDS_REVIEW
                    if _rule_modified(current, baseline.findings)
                    else MatchOutcome.NEW
                ),
                reasons=tuple(
                    _unresolved_reasons(current, candidates, baseline.findings)
                ),
            )
        )

    # Restore deterministic current-scan ordering.
    order = {record.finding_id: i for i, record in enumerate(current_findings)}
    results.sort(key=lambda result: order[result.current.finding_id])

    unmatched = tuple(
        record.finding_id
        for record in baseline.findings
        if record.finding_id not in consumed
    )
    report = MatchingReport(
        results=tuple(results),
        consumed_baseline_ids=tuple(sorted(consumed)),
        unmatched_baseline_ids=unmatched,
    )
    assert report.conserves(len(current_findings), len(baseline.findings))
    return report


def _edge_strength(edge: _Edge) -> int:
    """Higher means stronger, more directly provable correspondence."""
    same_file = edge.current.path == edge.baseline.path
    same_range = (
        edge.current.range.start_line == edge.baseline.range.start_line
        and edge.current.range.end_line == edge.baseline.range.end_line
    )
    if edge.via_mapping is not None:
        # An explicit mapping is the gold evidence; an exact range is stronger.
        return 4 if same_range else 3
    if same_file and same_range:
        # Same file and unchanged location: effectively an identity move.
        return 2
    if same_file:
        # Same file but shifted lines, proven via equivalent snippet.
        return 1
    return 0


def _resolve_component(
    component: Set[str], component_edges: Sequence[_Edge]
) -> Tuple[Optional[List[_Edge]], Set[str]]:
    """Find a unique best one-to-one assignment within a connected component.

    The assignment maximizes, in order: the number of covered current
    findings, then the total evidence strength. It is accepted only when the
    best solution is unique. ``None`` plus the full component id set signals an
    unresolvable component (held for review). Otherwise the chosen edges and
    the set of unmatched current finding ids are returned.
    """
    current_ids = sorted(component)
    edges_by_current: Dict[str, List[_Edge]] = {}
    for edge in component_edges:
        edges_by_current.setdefault(edge.current.finding_id, []).append(edge)

    best: Optional[List[_Edge]] = None
    best_cardinality = -1
    best_score: Optional[int] = None
    distinct_best = 0

    def backtrack(index: int, used_baseline: Set[str], chosen: List[_Edge]) -> None:
        nonlocal best, best_cardinality, best_score, distinct_best
        if index == len(current_ids):
            cardinality = len(chosen)
            score = sum(_edge_strength(edge) for edge in chosen)
            signature = tuple(
                sorted(
                    (edge.current.finding_id, edge.baseline.finding_id)
                    for edge in chosen
                )
            )
            better = cardinality > best_cardinality or (
                cardinality == best_cardinality
                and (best_score is None or score > best_score)
            )
            if better:
                best_cardinality = cardinality
                best_score = score
                best = list(chosen)
                distinct_best = 1
                best_signature[0] = signature
            elif (
                cardinality == best_cardinality
                and score == best_score
                and signature != best_signature[0]
            ):
                distinct_best += 1
            return
        for edge in edges_by_current.get(current_ids[index], []):
            if edge.baseline.finding_id in used_baseline:
                continue
            chosen.append(edge)
            backtrack(
                index + 1,
                used_baseline | {edge.baseline.finding_id},
                chosen,
            )
            chosen.pop()
        # Also explore leaving this current finding unmatched (the copy case).
        backtrack(index + 1, used_baseline, chosen)

    # Mutable holder so the nested function can track the winning signature.
    best_signature: List[Optional[tuple]] = [None]
    backtrack(0, set(), [])
    if best is None or distinct_best != 1:
        return None, set(component)
    matched_ids = {edge.current.finding_id for edge in best}
    return best, set(component) - matched_ids


def _connected_components(
    current_findings: Sequence[FindingRecord], edges: Sequence[_Edge]
) -> List[Set[str]]:
    """Group current finding ids joined through shared baseline findings."""
    current_ids_with_edges = {edge.current.finding_id for edge in edges}
    adjacency: Dict[str, Set[str]] = {
        record.finding_id: set() for record in current_findings
    }
    baseline_to_suitors: Dict[str, List[str]] = {}
    for edge in edges:
        baseline_to_suitors.setdefault(edge.baseline.finding_id, []).append(
            edge.current.finding_id
        )
    for suitors in baseline_to_suitors.values():
        for suitor in suitors:
            adjacency.setdefault(suitor, set()).update(
                s for s in suitors if s != suitor
            )

    seen: Set[str] = set()
    components: List[Set[str]] = []
    for node in current_ids_with_edges:
        if node in seen:
            continue
        stack = [node]
        component: Set[str] = set()
        while stack:
            current_node = stack.pop()
            if current_node in seen:
                continue
            seen.add(current_node)
            component.add(current_node)
            stack.extend(adjacency[current_node] - seen)
        if component & current_ids_with_edges:
            components.append(component)
    return components


def _unchanged_reason(edge: _Edge) -> str:
    if edge.via_mapping is not None:
        mapping = edge.via_mapping
        return (
            "unchanged: identical rule semantics; code linked by explicit "
            f"{mapping.kind} source mapping from "
            f"{mapping.baseline.path}:{mapping.baseline.start_line} to "
            f"{mapping.current.path}:{mapping.current.start_line}; snippets "
            "equivalent modulo formatting"
        )
    return (
        "unchanged: identical rule semantics and same file; in-place move "
        "confirmed by equivalent snippet modulo formatting"
    )


def _unresolved_reasons(
    current: FindingRecord,
    candidates: Sequence[_Edge],
    baseline_findings: Sequence[FindingRecord],
) -> List[str]:
    reasons: List[str] = []
    if _rule_modified(current, baseline_findings):
        reasons.append(
            "needs-review: a baseline rule shares id "
            f"{current.rule_id!r} but its semantic content changed; the rule "
            "must be re-reviewed"
        )
    if not candidates:
        reasons.append(
            "new: no baseline finding with identical rule semantics and a "
            "provable source correspondence"
        )
    return reasons


def _ambiguity_reasons(
    current: FindingRecord,
    candidates: Sequence[_Edge],
    component_edges: Sequence[_Edge],
) -> List[str]:
    """Explain why an ambiguous connected component is held for review."""
    reasons: List[str] = []
    contested_baselines = sorted(
        {
            edge.baseline.finding_id
            for edge in component_edges
            if sum(
                1
                for other in component_edges
                if other.baseline.finding_id == edge.baseline.finding_id
            )
            > 1
        }
    )
    multiple_candidates = len({edge.baseline.finding_id for edge in candidates}) > 1
    if multiple_candidates:
        ids = sorted(edge.baseline.finding_id for edge in candidates)
        reasons.append(
            "needs-review: multiple baseline candidates are plausible "
            f"({ids}); refusing to guess"
        )
    if contested_baselines:
        reasons.append(
            "needs-review: baseline finding(s) "
            f"{contested_baselines} also match another current finding "
            "(duplicate/copy/split); a baseline finding can suppress at most "
            "one current finding"
        )
    implicit = sorted(
        {edge.baseline.finding_id for edge in candidates if edge.via_mapping is None}
    )
    if implicit and not contested_baselines and not multiple_candidates:
        reasons.append(
            "needs-review: correspondence relies on same-file similarity "
            f"({implicit}) without an explicit source mapping"
        )
    if not reasons:
        reasons.append(
            "needs-review: the one-to-one correspondence could not be proven "
            "unambiguously"
        )
    return reasons
