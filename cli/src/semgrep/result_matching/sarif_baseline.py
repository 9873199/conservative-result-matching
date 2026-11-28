"""Pure-Python application of baseline state onto a SARIF document.

The canonical SARIF renderer lives in OCaml behind an RPC. This module is a
small, dependency-free post-processor that takes the rendered SARIF document
and stamps each ``result`` with its SARIF ``baselineState`` (and a property-bag
entry for the non-standard ``needs-review`` state plus the reviewable reason).

It is deliberately conservative:

- results that cannot be correlated to a :class:`MatchResult` are left
  untouched, so the original alert remains fully exportable;
- correlating keys (rule id + artifact uri + start line) are taken from the
  already-rendered result, never re-derived from a global text hash;
- the operation is idempotent and never removes results.
"""

from __future__ import annotations

import json
from pathlib import PurePosixPath
from typing import Any
from typing import Dict
from typing import Mapping
from typing import Sequence
from typing import Tuple

from semgrep.result_matching.model import MatchResult

BASELINE_PROPERTY_KEY = "semgrep.baselineState"
BASELINE_REASON_KEY = "semgrep.baselineReason"


def _result_locator(result: Mapping[str, Any]) -> Tuple[str, str, int]:
    """Extract ``(rule_id, posix_uri, start_line)`` from a SARIF result."""
    rule_id = str(result.get("ruleId", ""))
    locations = result.get("locations") or []
    uri = ""
    start_line = 0
    if locations:
        physical = locations[0].get("physicalLocation", {})
        artifact = physical.get("artifactLocation", {})
        uri = str(artifact.get("uri", ""))
        region = physical.get("region", {})
        # SARIF line/column numbers are 1-based, matching Semgrep positions.
        start_line = int(region.get("startLine", 0))
    return rule_id, PurePosixPath(uri).as_posix(), start_line


def _match_index(
    results: Sequence[MatchResult],
) -> Dict[Tuple[str, str, int], MatchResult]:
    index: Dict[Tuple[str, str, int], MatchResult] = {}
    for match in results:
        key = (
            match.current.rule_id,
            PurePosixPath(match.current.path).as_posix(),
            match.current.range.start_line,
        )
        index.setdefault(key, match)
    return index


def annotate_sarif(
    sarif_text: str,
    match_results: Sequence[MatchResult],
) -> str:
    """Return ``sarif_text`` with baseline state applied to every run.

    Raises ``ValueError`` if the input is not a recognizable SARIF document.
    """
    document = json.loads(sarif_text)
    if not isinstance(document, dict) or not isinstance(document.get("runs"), list):
        raise ValueError("not a SARIF document: missing top-level 'runs' array")

    index = _match_index(match_results)
    for run in document["runs"]:
        for result in run.get("results", []) or []:
            key = _result_locator(result)
            match = index.get(key)
            if match is None:
                continue
            _apply_state(result, match)
    return json.dumps(document, indent=2)


def _apply_state(result: Dict[str, Any], match: MatchResult) -> None:
    properties = dict(result.get("properties") or {})
    properties[BASELINE_PROPERTY_KEY] = match.outcome.value
    if match.reasons:
        properties[BASELINE_REASON_KEY] = "; ".join(match.reasons)
    result["properties"] = properties

    sarif_state = match.outcome.sarif_baseline_state
    if sarif_state is not None:
        result["baselineState"] = sarif_state
    else:
        # SARIF has no native "needs review" state; record it only in the
        # property bag and leave any pre-existing baselineState untouched.
        result.setdefault("baselineState", "new")
