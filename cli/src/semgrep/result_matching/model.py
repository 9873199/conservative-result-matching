"""Typed data model for conservative cross-scan result matching.

Every finding (from either the baseline or the current scan) is normalized
into a :class:`FindingRecord`. A :class:`SourceMapping` captures an explicit,
auditable correspondence between source ranges, and :class:`MatchResult`
records the final decision for each current finding together with a
reviewable reason.

The model deliberately keeps source location and matched text separate so
that line shifts and renames can only be reconciled through an explicit
mapping rather than by global content lookup.
"""

from __future__ import annotations

from dataclasses import dataclass
from dataclasses import field
from enum import Enum
from typing import Any
from typing import Mapping
from typing import Optional
from typing import Tuple


class MatchOutcome(str, Enum):
    """Baseline status assigned to a *current* finding.

    The values map onto SARIF ``result.baselineState`` where a native mapping
    exists; ``NEEDS_REVIEW`` is carried in the SARIF property bag because the
    SARIF standard has no dedicated "needs review" baseline state.
    """

    UNCHANGED = "unchanged"
    NEW = "new"
    NEEDS_REVIEW = "needs-review"

    @property
    def sarif_baseline_state(self) -> Optional[str]:
        """SARIF v2.1.0 ``baselineState`` value, if a standard one exists."""
        return {
            MatchOutcome.UNCHANGED: "unchanged",
            MatchOutcome.NEW: "new",
            MatchOutcome.NEEDS_REVIEW: None,
        }[self]


@dataclass(frozen=True)
class SourceRange:
    """A half-open, line-based source range inside a single file.

    Line numbers are 1-based and inclusive on both ends, matching Semgrep
    ``start.line`` / ``end.line``.
    """

    path: str
    start_line: int
    end_line: int
    start_col: int = 0
    end_col: int = 0

    def __post_init__(self) -> None:
        if not self.path:
            raise ValueError("SourceRange.path must be non-empty")
        if self.start_line < 1 or self.end_line < self.start_line:
            raise ValueError(
                f"invalid line range {self.start_line}-{self.end_line} for "
                f"{self.path}"
            )

    @property
    def line_span(self) -> Tuple[int, int]:
        return self.start_line, self.end_line


@dataclass(frozen=True)
class SourceMapping:
    """An explicit, directioned mapping from a baseline range to a current range.

    ``baseline`` and ``current`` must describe the same underlying code after
    accounting for renames, line shifts, splits or merges. The mapping is
    *evidence*: the matcher still requires matching rule semantics and a
    compatible snippet before accepting it.
    """

    baseline: SourceRange
    current: SourceRange
    kind: str = "explicit"

    def __post_init__(self) -> None:
        if self.kind not in SourceMapping.allowed_kinds():
            raise ValueError(f"unsupported source mapping kind: {self.kind}")

    @staticmethod
    def allowed_kinds() -> frozenset[str]:
        return frozenset({"explicit", "rename", "line-shift", "split", "merge"})


@dataclass(frozen=True)
class FindingRecord:
    """A normalized view of one finding from one scan.

    Attributes:
        finding_id: Stable identifier of this finding within its own scan
            (e.g. the Semgrep match-based id). Used only for bookkeeping.
        rule_id: Rule id as emitted by the engine (may be renamed over time).
        rule_semantic_digest: Content hash of the rule's *semantics*, so that
            two rules sharing an id but differing in content do not match.
        path: Repository-relative POSIX path of the matched target.
        range: Exact matched source range.
        snippet: Raw matched text as captured at scan time.
        normalized_snippet: Whitespace-insensitive form of ``snippet`` used
            only as a secondary confirmation, never for global lookup.
        context: Surrounding source context captured with the finding.
        scan_config_digest: Hash of the effective scan configuration, used to
            reject comparisons across incompatible configurations.
        raw: Original finding payload, retained so the full alert can still be
            exported unchanged.
    """

    finding_id: str
    rule_id: str
    rule_semantic_digest: str
    path: str
    range: SourceRange
    snippet: str
    normalized_snippet: str
    context: str
    scan_config_digest: str
    raw: Mapping[str, Any] = field(default_factory=dict, compare=False)


@dataclass(frozen=True)
class BaselineRecord:
    """An authorized, validated baseline snapshot and its explicit mappings."""

    format_version: str
    repository_id: str
    scan_config_digest: str
    findings: Tuple[FindingRecord, ...]
    source_mappings: Tuple[SourceMapping, ...]


@dataclass(frozen=True)
class MatchResult:
    """The decision for a single current-scan finding.

    ``baseline_finding_id`` is set only when an unambiguous, one-to-one match
    was established. ``reasons`` always carries human-reviewable evidence
    explaining the decision.
    """

    current: FindingRecord
    outcome: MatchOutcome
    reasons: Tuple[str, ...]
    baseline_finding_id: Optional[str] = None

    @property
    def is_unchanged(self) -> bool:
        return self.outcome is MatchOutcome.UNCHANGED
