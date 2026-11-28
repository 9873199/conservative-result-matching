"""Conservative, one-to-one result matching between two Semgrep scans.

This package decides whether a finding produced by the *current* scan is the
same finding that was already present in an *authorized baseline* scan.

Design goals (see the matching design in ``matcher.py``):

- A finding is marked ``unchanged`` only when the rule semantics are
  provably identical **and** the matched code can be linked through an
  explicit, in-repository source mapping. A normalized-text hash is never used
  on its own to find a match anywhere in the repository.
- Matching is strictly one-to-one. When the correspondence is ambiguous (a
  copied snippet, a file split/merge, several rules at one location) the
  affected findings are left as ``new`` / ``needs_review`` with a human
  reviewable reason instead of being silently suppressed.
- A baseline document that is missing required fields, references paths
  outside the repository, belongs to another repository, or uses an
  incompatible format version is rejected outright rather than silently
  downgraded to looser matching.

The package is pure Python and does not perform any network access; it only
  reads the baseline document and files inside the provided repository root.
"""

from semgrep.result_matching.model import BaselineRecord
from semgrep.result_matching.model import FindingRecord
from semgrep.result_matching.model import MatchOutcome
from semgrep.result_matching.model import MatchResult
from semgrep.result_matching.model import SourceMapping
from semgrep.result_matching.model import SourceRange

__all__ = [
    "BaselineRecord",
    "FindingRecord",
    "MatchOutcome",
    "MatchResult",
    "SourceMapping",
    "SourceRange",
]
