"""High-level entry point for conservative baseline result matching.

This facade wires together baseline authorization, the one-to-one matcher and
(optionally) SARIF annotation. It performs no network access and only reads
the baseline document plus files inside the repository root.
"""

from __future__ import annotations
from pathlib import Path
from typing import Any
from typing import Mapping
from typing import Optional
from typing import Sequence

from semgrep.result_matching.baseline import load_baseline
from semgrep.result_matching.baseline import load_baseline_file
from semgrep.result_matching.matcher import MatchingReport
from semgrep.result_matching.matcher import match_results
from semgrep.result_matching.model import BaselineRecord
from semgrep.result_matching.model import FindingRecord
from semgrep.result_matching.sarif_baseline import annotate_sarif


def match_against_baseline(
    current_findings: Sequence[FindingRecord],
    baseline_document: Mapping[str, Any],
    *,
    repository_id: str,
    repo_root: Path,
    current_scan_config: Any,
) -> MatchingReport:
    """Authorize ``baseline_document`` then match ``current_findings`` against it."""
    baseline: BaselineRecord = load_baseline(
        baseline_document,
        repository_id=repository_id,
        repo_root=repo_root,
        current_scan_config=current_scan_config,
    )
    return match_results(current_findings, baseline)


def match_against_baseline_file(
    current_findings: Sequence[FindingRecord],
    baseline_path: Path,
    *,
    repository_id: str,
    repo_root: Path,
    current_scan_config: Any,
) -> MatchingReport:
    """File-based variant of :func:`match_against_baseline`."""
    baseline = load_baseline_file(
        baseline_path,
        repository_id=repository_id,
        repo_root=repo_root,
        current_scan_config=current_scan_config,
    )
    return match_results(current_findings, baseline)


def annotate_report_sarif(sarif_text: str, report: MatchingReport) -> str:
    """Apply a :class:`MatchingReport` to a rendered SARIF document."""
    return annotate_sarif(sarif_text, report.results)


def state_by_finding_id(report: MatchingReport) -> Mapping[str, str]:
    """Convenience map ``finding_id -> outcome value`` for result objects."""
    return {
        result.current.finding_id: result.outcome.value for result in report.results
    }


def reason_by_finding_id(
    report: MatchingReport,
) -> Mapping[str, Optional[str]]:
    """Convenience map ``finding_id -> joined review reason``."""
    return {
        result.current.finding_id: (
            "; ".join(result.reasons) if result.reasons else None
        )
        for result in report.results
    }
