"""Adapters between Semgrep engine objects and the result-matching model.

These conversions keep the matching core decoupled from the live
``RuleMatch`` / ``Rule`` types. They are intentionally lossless enough to
build :class:`FindingRecord` while preserving the original payload so the full
alert can still be exported.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from typing import Iterable
from typing import Mapping
from typing import Optional
from typing import Sequence
from typing import Tuple

from semgrep.result_matching.model import FindingRecord
from semgrep.result_matching.model import SourceRange
from semgrep.result_matching.normalization import normalize_snippet
from semgrep.result_matching.normalization import rule_semantic_digest
from semgrep.result_matching.normalization import scan_config_digest
from semgrep.rule import Rule
from semgrep.rule_match import RuleMatch


def _repo_relative_posix(path: Path, repo_root: Path) -> str:
    try:
        relative = path.resolve().relative_to(repo_root.resolve())
    except (ValueError, OSError):
        relative = Path(path)
    return relative.as_posix()


def rule_match_to_record(
    match: RuleMatch,
    rule: Rule,
    *,
    repo_root: Path,
    config_digest: str,
    finding_id: Optional[str] = None,
) -> FindingRecord:
    """Project a live :class:`RuleMatch` into a :class:`FindingRecord`."""
    snippet = "".join(match.lines)
    return FindingRecord(
        finding_id=finding_id or match.match_based_id,
        rule_id=match.rule_id,
        rule_semantic_digest=rule_semantic_digest(rule.raw),
        path=_repo_relative_posix(match.path, repo_root),
        range=SourceRange(
            path=_repo_relative_posix(match.path, repo_root),
            start_line=match.start.line,
            end_line=match.end.line,
            start_col=match.start.col,
            end_col=match.end.col,
        ),
        snippet=snippet,
        normalized_snippet=normalize_snippet(snippet),
        context=match.syntactic_context,
        scan_config_digest=config_digest,
        raw={"match_based_id": match.match_based_id},
    )


def flatten_rule_match_map(
    matches_by_rule: Mapping[Rule, Sequence[RuleMatch]],
    *,
    repo_root: Path,
    scan_config: Any,
) -> Tuple[FindingRecord, ...]:
    """Flatten a ``RuleMatchMap`` into ordered finding records."""
    config_digest = scan_config_digest(scan_config)
    records: list[FindingRecord] = []
    used_ids: set[str] = set()
    for rule, matches in matches_by_rule.items():
        for position, match in enumerate(matches):
            base_id = match.match_based_id
            finding_id = base_id
            # Two un-indexed matches can share a match_based_id; guarantee a
            # unique record id so the one-to-one matcher and its conservation
            # invariant never collapse distinct findings.
            if finding_id in used_ids:
                finding_id = f"{base_id}#{position}"
            while finding_id in used_ids:
                finding_id = f"{finding_id}-{len(used_ids)}"
            used_ids.add(finding_id)
            records.append(
                rule_match_to_record(
                    match,
                    rule,
                    repo_root=repo_root,
                    config_digest=config_digest,
                    finding_id=finding_id,
                )
            )
    return tuple(records)


def rule_semantic_digest_for(rule: Rule) -> str:
    """Convenience accessor used by callers that only need the digest."""
    return rule_semantic_digest(rule.raw)


def records_from_json_findings(
    findings: Iterable[Mapping[str, Any]],
    *,
    config_digest: str,
) -> Tuple[FindingRecord, ...]:
    """Build records from already-normalized JSON finding objects.

    Useful when current results are available only through their serialized
    form (for example in offline tooling).
    """
    records: list[FindingRecord] = []
    for item in findings:
        start = item["start"]
        end = item["end"]
        snippet = item["snippet"]
        records.append(
            FindingRecord(
                finding_id=item["finding_id"],
                rule_id=item["rule_id"],
                rule_semantic_digest=item["rule_semantic_digest"],
                path=item["path"],
                range=SourceRange(
                    path=item["path"],
                    start_line=start["line"],
                    end_line=end["line"],
                    start_col=start.get("col", 0),
                    end_col=end.get("col", 0),
                ),
                snippet=snippet,
                normalized_snippet=normalize_snippet(snippet),
                context=item.get("context", ""),
                scan_config_digest=item.get("scan_config_digest", config_digest),
                raw=dict(item),
            )
        )
    return tuple(records)
