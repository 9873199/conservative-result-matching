"""Strict authorization tests for baseline documents.

A document that is incomplete, foreign, out-of-bounds or version-incompatible
must be refused as an authorized baseline rather than silently downgraded to
looser matching.
"""

from __future__ import annotations

import copy

import pytest

from semgrep.result_matching.baseline import load_baseline
from semgrep.result_matching.exceptions import BaselineAuthorizationError
from semgrep.result_matching.exceptions import BaselineValidationError
from tests.default.unit.result_matching.builders import REPO_ID
from tests.default.unit.result_matching.builders import SCAN_CONFIG
from tests.default.unit.result_matching.builders import baseline_document
from tests.default.unit.result_matching.builders import finding


def _load(tmp_path, document):
    return load_baseline(
        document,
        repository_id=REPO_ID,
        repo_root=tmp_path,
        current_scan_config=SCAN_CONFIG,
    )


@pytest.mark.quick
def test_valid_document_loads(tmp_path):
    record = load_baseline  # import sanity
    assert record is load_baseline
    baseline = _load(tmp_path, baseline_document([finding("b1")]))
    assert baseline.repository_id == REPO_ID
    assert len(baseline.findings) == 1


@pytest.mark.quick
def test_foreign_repository_is_rejected(tmp_path):
    document = baseline_document(
        [finding("b1")], repository_id="sha256:some-other-repo"
    )
    with pytest.raises(BaselineAuthorizationError, match="repository identity"):
        _load(tmp_path, document)


@pytest.mark.quick
def test_incompatible_version_is_rejected(tmp_path):
    document = baseline_document([finding("b1")], format_version="9.9")
    with pytest.raises(BaselineAuthorizationError, match="format version"):
        _load(tmp_path, document)


@pytest.mark.quick
def test_incompatible_scan_config_is_rejected(tmp_path):
    other_config = {"rules": ["different.rule"], "options": {"timeout": 5}}
    document = baseline_document([finding("b1")], scan_config=other_config)
    with pytest.raises(BaselineAuthorizationError, match="configuration"):
        _load(tmp_path, document)


@pytest.mark.quick
def test_missing_envelope_field_is_rejected(tmp_path):
    document = baseline_document([finding("b1")])
    del document["repository_id"]
    with pytest.raises(BaselineAuthorizationError, match="envelope"):
        _load(tmp_path, document)


@pytest.mark.quick
def test_non_object_document_is_rejected(tmp_path):
    with pytest.raises(BaselineAuthorizationError, match="JSON object"):
        _load(tmp_path, ["not", "an", "object"])


@pytest.mark.quick
def test_missing_finding_field_is_rejected(tmp_path):
    document = baseline_document([finding("b1")])
    del document["findings"][0]["snippet"]
    with pytest.raises(BaselineValidationError, match="missing required fields"):
        _load(tmp_path, document)


@pytest.mark.quick
def test_duplicate_finding_id_is_rejected(tmp_path):
    document = baseline_document([finding("b1"), finding("b1")])
    with pytest.raises(BaselineValidationError, match="duplicate baseline finding_id"):
        _load(tmp_path, document)


@pytest.mark.quick
def test_path_traversal_is_rejected(tmp_path):
    document = baseline_document([finding("b1", path="../escape.py")])
    with pytest.raises(BaselineValidationError, match="escapes the repository"):
        _load(tmp_path, document)


@pytest.mark.quick
def test_absolute_path_is_rejected(tmp_path):
    document = baseline_document([finding("b1", path="/etc/passwd")])
    with pytest.raises(BaselineValidationError, match="repository-relative"):
        _load(tmp_path, document)


@pytest.mark.quick
def test_windows_drive_path_is_rejected(tmp_path):
    document = baseline_document([finding("b1", path="C:/secret.py")])
    with pytest.raises(BaselineValidationError):
        _load(tmp_path, document)


@pytest.mark.quick
def test_mapping_path_traversal_is_rejected(tmp_path):
    from tests.default.unit.result_matching.builders import mapping

    document = baseline_document(
        [finding("b1", path="a.py")],
        source_mappings=[
            mapping("a.py", "../outside.py", baseline_start=10, current_start=1)
        ],
    )
    with pytest.raises(BaselineValidationError, match="escapes the repository"):
        _load(tmp_path, document)


@pytest.mark.quick
def test_bad_line_range_is_rejected(tmp_path):
    document = baseline_document([finding("b1")])
    document["findings"][0]["end"]["line"] = 0
    with pytest.raises(BaselineValidationError, match="positive integer"):
        _load(tmp_path, document)


@pytest.mark.quick
def test_rejection_does_not_mutate_or_silently_match(tmp_path):
    document = baseline_document([finding("b1")])
    tampered = copy.deepcopy(document)
    tampered["repository_id"] = "sha256:attacker"
    # Original document remains valid; the tampered copy is rejected outright.
    assert _load(tmp_path, document).repository_id == REPO_ID
    with pytest.raises(BaselineAuthorizationError):
        _load(tmp_path, tampered)
