"""Explicit source mapping construction and containment checks.

Line shifts, renames, splits and merges are reconciled only through explicit
:class:`~semgrep.result_matching.model.SourceMapping` objects. This module
validates that every referenced path stays inside the repository root (so a
    malicious baseline cannot point at arbitrary files) and builds the range
    overlap index used by the matcher.
"""

from __future__ import annotations

from pathlib import Path
from pathlib import PurePosixPath
from typing import Iterable
from typing import List
from typing import Set
from typing import Tuple

from semgrep.result_matching.exceptions import BaselineValidationError
from semgrep.result_matching.model import FindingRecord
from semgrep.result_matching.model import SourceMapping
from semgrep.result_matching.model import SourceRange


def to_posix_relpath(path: str) -> str:
    """Normalize a repository-relative path to POSIX form."""
    return str(PurePosixPath(*Path(path).parts)) if Path(path).parts else path


def ensure_within_repo(repo_root: Path, relative_path: str) -> PurePosixPath:
    """Resolve a baseline-relative path and reject path traversal.

    Raises :class:`BaselineValidationError` if ``relative_path`` is absolute,
    escapes ``repo_root`` via ``..``, or contains a drive/root component.
    """
    candidate = PurePosixPath(relative_path)
    if candidate.is_absolute() or candidate.drive or candidate.root:
        raise BaselineValidationError(
            f"baseline path must be repository-relative, got {relative_path!r}"
        )
    normalized_parts: List[str] = []
    for part in candidate.parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not normalized_parts:
                raise BaselineValidationError(
                    "baseline path escapes the repository root: " f"{relative_path!r}"
                )
            normalized_parts.pop()
            continue
        normalized_parts.append(part)
    resolved = (
        PurePosixPath(*normalized_parts) if normalized_parts else PurePosixPath(".")
    )
    # Defense in depth: confirm the absolute join also stays under the root.
    absolute_root = repo_root.resolve()
    absolute_target = (absolute_root / Path(*resolved.parts)).resolve()
    if (
        absolute_root != absolute_target
        and absolute_root not in absolute_target.parents
    ):
        raise BaselineValidationError(
            "baseline path resolves outside the repository root: " f"{relative_path!r}"
        )
    return resolved


def _ranges_overlap(left: SourceRange, right: SourceRange) -> bool:
    """Line/column aware overlap test for two ranges in the same file."""
    if left.path != right.path:
        return False
    if left.end_line < right.start_line or right.end_line < left.start_line:
        return False
    # On a shared boundary line, require column overlap.
    if left.end_line == right.start_line and left.end_col <= right.start_col:
        return False
    if right.end_line == left.start_line and right.end_col <= left.start_col:
        return False
    return True


class SourceMapIndex:
    """Bidirectional lookup of explicit source mappings.

    The index answers: given a current-scan finding range, which baseline
    range(s) does an explicit mapping connect it to? Each side is indexed
    independently so ambiguous splits/merges produce multiple candidates that
    the conservative matcher then refuses to auto-resolve.
    """

    def __init__(self, mappings: Iterable[SourceMapping]) -> None:
        self._mappings: Tuple[SourceMapping, ...] = tuple(mappings)
        self._by_current: List[SourceMapping] = list(self._mappings)
        self._by_baseline: List[SourceMapping] = list(self._mappings)

    @property
    def mappings(self) -> Tuple[SourceMapping, ...]:
        return self._mappings

    def mappings_for_current(self, record: FindingRecord) -> List[SourceMapping]:
        return [
            mapping
            for mapping in self._by_current
            if mapping.current.path == record.path
            and _ranges_overlap(mapping.current, record.range)
        ]

    def mappings_for_baseline(self, record: FindingRecord) -> List[SourceMapping]:
        return [
            mapping
            for mapping in self._by_baseline
            if mapping.baseline.path == record.path
            and _ranges_overlap(mapping.baseline, record.range)
        ]

    def baseline_paths(self) -> Set[str]:
        return {mapping.baseline.path for mapping in self._mappings}

    def current_paths(self) -> Set[str]:
        return {mapping.current.path for mapping in self._mappings}
