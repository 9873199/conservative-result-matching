"""Loading and strict authorization of a baseline result document.

A baseline is only trusted when it is a complete, self-describing document:
it must identify its repository and format version, carry the effective scan
configuration, and each finding must include the location, matched snippet and
context needed to prove a correspondence. Any violation raises an error and
the document is refused as an authorized baseline -- we never silently relax
the matching rules.

The document schema (all paths repository-relative)::

    {
      "format_version": "1.0",
      "repository_id": "sha256:<...>",
      "scan_config": { ... effective config ... },
      "findings": [
        {
          "finding_id": "...",
          "rule_id": "...",
          "rule": { ... full rule YAML ... },
          "path": "src/a.py",
          "start": {"line": 10, "col": 4},
          "end":   {"line": 12, "col": 9},
          "snippet": "eval(x)",
          "context": "...",
          "scan_config": { ... optional per-finding override ... }
        }
      ],
      "source_mappings": [
        {
          "kind": "rename",
          "baseline": {"path": "old/a.py", "start_line": 1, ...},
          "current":  {"path": "new/a.py", "start_line": 4, ...}
        }
      ]
    }
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from typing import Mapping
from typing import Sequence
from typing import Tuple

from semgrep.result_matching.exceptions import BaselineAuthorizationError
from semgrep.result_matching.exceptions import BaselineValidationError
from semgrep.result_matching.model import BaselineRecord
from semgrep.result_matching.model import FindingRecord
from semgrep.result_matching.model import SourceMapping
from semgrep.result_matching.model import SourceRange
from semgrep.result_matching.normalization import normalize_snippet
from semgrep.result_matching.normalization import rule_semantic_digest
from semgrep.result_matching.normalization import scan_config_digest
from semgrep.result_matching.source_mapping import ensure_within_repo

SUPPORTED_FORMAT_VERSIONS = frozenset({"1.0"})

_REQUIRED_ENVELOPE_KEYS = frozenset(
    {"format_version", "repository_id", "scan_config", "findings"}
)
_REQUIRED_FINDING_KEYS = frozenset(
    {
        "finding_id",
        "rule_id",
        "rule",
        "path",
        "start",
        "end",
        "snippet",
        "context",
    }
)


def _require_mapping(value: Any, description: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise BaselineValidationError(f"{description} must be an object")
    return value


def _require_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value:
        raise BaselineValidationError(
            f"field {field_name!r} must be a non-empty string"
        )
    return value


def _position(value: Any, field_name: str) -> Tuple[int, int]:
    obj = _require_mapping(value, field_name)
    line = obj.get("line")
    col = obj.get("col", 0)
    if not isinstance(line, int) or isinstance(line, bool) or line < 1:
        raise BaselineValidationError(f"{field_name}.line must be a positive integer")
    if not isinstance(col, int) or isinstance(col, bool) or col < 0:
        raise BaselineValidationError(
            f"{field_name}.col must be a non-negative integer"
        )
    return line, col


def _source_range(obj: Mapping[str, Any], repo_root: Path, prefix: str) -> SourceRange:
    raw_path = _require_str(obj.get("path"), f"{prefix}.path")
    safe_path = ensure_within_repo(repo_root, raw_path)
    start_line, start_col = _position(obj.get("start"), f"{prefix}.start")
    end_line, end_col = _position(obj.get("end"), f"{prefix}.end")
    try:
        return SourceRange(
            path=str(safe_path),
            start_line=start_line,
            end_line=end_line,
            start_col=start_col,
            end_col=end_col,
        )
    except ValueError as exc:
        raise BaselineValidationError(str(exc)) from exc


def _finding(
    obj: Any, repo_root: Path, envelope_config_digest: str, index: int
) -> FindingRecord:
    data = _require_mapping(obj, f"findings[{index}]")
    missing = _REQUIRED_FINDING_KEYS - data.keys()
    if missing:
        raise BaselineValidationError(
            f"findings[{index}] missing required fields: " f"{sorted(missing)}"
        )
    rule_raw = _require_mapping(data["rule"], f"findings[{index}].rule")
    snippet = data["snippet"]
    context = data["context"]
    if not isinstance(snippet, str) or not isinstance(context, str):
        raise BaselineValidationError(
            f"findings[{index}] snippet and context must be strings"
        )
    record = FindingRecord(
        finding_id=_require_str(data["finding_id"], f"findings[{index}].finding_id"),
        rule_id=_require_str(data["rule_id"], f"findings[{index}].rule_id"),
        rule_semantic_digest=rule_semantic_digest(rule_raw),
        path=str(
            ensure_within_repo(
                repo_root, _require_str(data["path"], f"findings[{index}].path")
            )
        ),
        range=_source_range(data, repo_root, f"findings[{index}]"),
        snippet=snippet,
        normalized_snippet=normalize_snippet(snippet),
        context=context,
        scan_config_digest=(
            scan_config_digest(data["scan_config"])
            if data.get("scan_config") is not None
            else envelope_config_digest
        ),
        raw=dict(data),
    )
    return record


def _mapping(obj: Any, repo_root: Path, index: int) -> SourceMapping:
    data = _require_mapping(obj, f"source_mappings[{index}]")
    kind = data.get("kind", "explicit")
    if not isinstance(kind, str):
        raise BaselineValidationError(f"source_mappings[{index}].kind must be a string")
    baseline_range = _source_range(
        _require_mapping(data.get("baseline"), f"source_mappings[{index}].baseline"),
        repo_root,
        f"source_mappings[{index}].baseline",
    )
    current_range = _source_range(
        _require_mapping(data.get("current"), f"source_mappings[{index}].current"),
        repo_root,
        f"source_mappings[{index}].current",
    )
    try:
        return SourceMapping(baseline=baseline_range, current=current_range, kind=kind)
    except ValueError as exc:
        raise BaselineValidationError(str(exc)) from exc


def _envelope(document: Any) -> Mapping[str, Any]:
    if not isinstance(document, Mapping):
        raise BaselineAuthorizationError("baseline document must be a JSON object")
    missing = _REQUIRED_ENVELOPE_KEYS - document.keys()
    if missing:
        raise BaselineAuthorizationError(
            "baseline document is missing required envelope fields: "
            f"{sorted(missing)}"
        )
    return document


def load_baseline(
    document: Mapping[str, Any],
    *,
    repository_id: str,
    repo_root: Path,
    current_scan_config: Any,
) -> BaselineRecord:
    """Validate ``document`` and build an authorized :class:`BaselineRecord`.

    Raises :class:`BaselineAuthorizationError` for repository/version/config
    incompatibilities and :class:`BaselineValidationError` for malformed
    records or out-of-bounds paths. Both refuse the baseline rather than
    degrading matching.
    """
    envelope = _envelope(document)

    format_version = envelope["format_version"]
    if not isinstance(format_version, str):
        raise BaselineAuthorizationError("format_version must be a string")
    if format_version not in SUPPORTED_FORMAT_VERSIONS:
        raise BaselineAuthorizationError(
            f"incompatible baseline format version {format_version!r}; "
            f"supported versions: {sorted(SUPPORTED_FORMAT_VERSIONS)}"
        )

    baseline_repo_id = _require_str(envelope["repository_id"], "repository_id")
    if baseline_repo_id != repository_id:
        raise BaselineAuthorizationError(
            "baseline repository identity "
            f"{baseline_repo_id!r} does not match current repository "
            f"{repository_id!r}; refusing to use a foreign baseline"
        )

    envelope_config_digest = scan_config_digest(envelope["scan_config"])
    current_config_digest = scan_config_digest(current_scan_config)
    if envelope_config_digest != current_config_digest:
        raise BaselineAuthorizationError(
            "baseline scan configuration does not match the current scan "
            "configuration; comparisons across incompatible configurations "
            "are not authorized"
        )

    raw_findings = envelope["findings"]
    if not isinstance(raw_findings, Sequence) or isinstance(raw_findings, str):
        raise BaselineValidationError("findings must be an array")
    findings = tuple(
        _finding(item, repo_root, envelope_config_digest, idx)
        for idx, item in enumerate(raw_findings)
    )

    seen_ids: set[str] = set()
    for record in findings:
        if record.finding_id in seen_ids:
            raise BaselineValidationError(
                f"duplicate baseline finding_id {record.finding_id!r}"
            )
        seen_ids.add(record.finding_id)
        if record.scan_config_digest != envelope_config_digest:
            raise BaselineAuthorizationError(
                "per-finding scan configuration differs from the envelope "
                f"configuration for finding {record.finding_id!r}"
            )

    raw_mappings = envelope.get("source_mappings", [])
    if not isinstance(raw_mappings, Sequence) or isinstance(raw_mappings, str):
        raise BaselineValidationError("source_mappings must be an array")
    mappings = tuple(
        _mapping(item, repo_root, idx) for idx, item in enumerate(raw_mappings)
    )

    return BaselineRecord(
        format_version=format_version,
        repository_id=baseline_repo_id,
        scan_config_digest=envelope_config_digest,
        findings=findings,
        source_mappings=mappings,
    )


def load_baseline_file(
    path: Path,
    *,
    repository_id: str,
    repo_root: Path,
    current_scan_config: Any,
) -> BaselineRecord:
    """Read a baseline JSON file and delegate to :func:`load_baseline`."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise BaselineValidationError(
            f"cannot read baseline file {path}: {exc}"
        ) from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise BaselineValidationError(
            f"baseline file {path} is not valid JSON: {exc}"
        ) from exc
    return load_baseline(
        document,
        repository_id=repository_id,
        repo_root=repo_root,
        current_scan_config=current_scan_config,
    )
