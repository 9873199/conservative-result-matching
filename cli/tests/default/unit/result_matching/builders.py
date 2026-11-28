"""Synthetic, in-memory builders for result-matching tests.

These helpers construct finding records and baseline documents without any
engine or network access, so the matching rules can be exercised exhaustively
and deterministically.
"""

from __future__ import annotations

from typing import Any
from typing import Dict
from typing import Mapping
from typing import Optional
from typing import Sequence

from semgrep.result_matching.model import FindingRecord
from semgrep.result_matching.model import SourceMapping
from semgrep.result_matching.model import SourceRange
from semgrep.result_matching.normalization import normalize_snippet
from semgrep.result_matching.normalization import rule_semantic_digest
from semgrep.result_matching.normalization import scan_config_digest

REPO_ID = "sha256:test-repo-identity"
SCAN_CONFIG: Dict[str, Any] = {
    "rules": ["rule.eval"],
    "options": {"timeout": 30},
}
CONFIG_DIGEST = scan_config_digest(SCAN_CONFIG)


def rule_raw(rule_id: str, *, pattern: str = "eval($X)") -> Dict[str, Any]:
    return {
        "id": rule_id,
        "languages": ["python"],
        "severity": "ERROR",
        "message": "avoid eval",
        "pattern": pattern,
    }


def finding(
    finding_id: str,
    *,
    rule_id: str = "rule.eval",
    rule: Optional[Mapping[str, Any]] = None,
    path: str = "src/app.py",
    start_line: int = 10,
    end_line: Optional[int] = None,
    start_col: int = 4,
    end_col: int = 12,
    snippet: str = "eval(user_input)",
    context: str = "",
    config_digest: str = CONFIG_DIGEST,
) -> FindingRecord:
    effective_rule = rule if rule is not None else rule_raw(rule_id)
    rule_content = dict(effective_rule)
    rule_content["id"] = rule_id
    effective_end_line = end_line if end_line is not None else start_line
    return FindingRecord(
        finding_id=finding_id,
        rule_id=rule_id,
        rule_semantic_digest=rule_semantic_digest(rule_content),
        path=path,
        range=SourceRange(
            path=path,
            start_line=start_line,
            end_line=effective_end_line,
            start_col=start_col,
            end_col=end_col,
        ),
        snippet=snippet,
        normalized_snippet=normalize_snippet(snippet),
        context=context,
        scan_config_digest=config_digest,
        raw={"id": finding_id, "rule": rule_content},
    )


def mapping(
    baseline_path: str,
    current_path: str,
    *,
    baseline_start: int,
    current_start: int,
    baseline_end: Optional[int] = None,
    current_end: Optional[int] = None,
    kind: str = "rename",
    baseline_col: int = 4,
    current_col: int = 4,
) -> SourceMapping:
    return SourceMapping(
        baseline=SourceRange(
            path=baseline_path,
            start_line=baseline_start,
            end_line=baseline_end or baseline_start,
            start_col=baseline_col,
            end_col=baseline_col + 8,
        ),
        current=SourceRange(
            path=current_path,
            start_line=current_start,
            end_line=current_end or current_start,
            start_col=current_col,
            end_col=current_col + 8,
        ),
        kind=kind,
    )


def baseline_document(
    findings: Sequence[FindingRecord],
    *,
    source_mappings: Optional[Sequence[SourceMapping]] = None,
    repository_id: str = REPO_ID,
    scan_config: Any = SCAN_CONFIG,
    format_version: str = "1.0",
) -> Dict[str, Any]:
    return {
        "format_version": format_version,
        "repository_id": repository_id,
        "scan_config": scan_config,
        "findings": [
            {
                "finding_id": record.finding_id,
                "rule_id": record.rule_id,
                "rule": record.raw.get("rule", rule_raw(record.rule_id)),
                "path": record.path,
                "start": {
                    "line": record.range.start_line,
                    "col": record.range.start_col,
                },
                "end": {
                    "line": record.range.end_line,
                    "col": record.range.end_col,
                },
                "snippet": record.snippet,
                "context": record.context,
            }
            for record in findings
        ],
        "source_mappings": [
            {
                "kind": item.kind,
                "baseline": {
                    "path": item.baseline.path,
                    "start": {
                        "line": item.baseline.start_line,
                        "col": item.baseline.start_col,
                    },
                    "end": {
                        "line": item.baseline.end_line,
                        "col": item.baseline.end_col,
                    },
                },
                "current": {
                    "path": item.current.path,
                    "start": {
                        "line": item.current.start_line,
                        "col": item.current.start_col,
                    },
                    "end": {
                        "line": item.current.end_line,
                        "col": item.current.end_col,
                    },
                },
            }
            for item in (source_mappings or [])
        ],
    }
