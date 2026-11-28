"""Deterministic normalization and hashing helpers.

These helpers turn rule definitions, scan configurations and matched source
text into stable, content-derived digests. The digests are used to:

- prove that two rules have identical *semantics* even if their id is the
  same (a renamed-but-identical rule) or their content has changed (same id,
  different body -> never matched);
- confirm that two snippets describe the same code after ordinary formatting
  changes.

Crucially, snippet normalization is only used to *confirm* a candidate that
  was already linked by an explicit source mapping. It is never used to search
  for a matching finding anywhere else in the repository.
"""

from __future__ import annotations

import hashlib
import json
import re
import textwrap
from typing import Any
from typing import Mapping

# Rule keys that do not change *what code a rule matches*. Two rules that
# differ only in these keys still have identical matching semantics.
_NON_SEMANTIC_RULE_KEYS = frozenset(
    {
        "id",
        "message",
        "severity",
        "metadata",
        "paths",
        "fix",
        "fix-regex",
        "description",
    }
)

# Inline ``# nosemgrep`` annotations suppress reporting but do not alter the
# underlying matched code, mirroring RuleMatch.get_syntactic_context.
_NOSEM_INLINE_RE = re.compile(r"#\s*nosem(?:grep)?(?:\s*:\s*[^\s]+)*\s*$")
_WHITESPACE_RE = re.compile(r"\s+")
# Whitespace immediately next to structural punctuation is not significant.
_PUNCT_SPACE_RE = re.compile(r"\s*([(){}\[\],:;=+\-*/<>!&|%])\s*")


def canonical_json(value: Any) -> str:
    """Serialize ``value`` deterministically, independent of key order."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def rule_semantic_digest(rule_raw: Mapping[str, Any]) -> str:
    """Hash the matching semantics of a rule, ignoring presentation metadata.

    A rule's id, message, severity, metadata and autofix are excluded because
    they do not change which code is matched. Everything that influences
    pattern matching (patterns, taint sources/sinks, metavariable predicates,
    mode, options, ...) is retained. Therefore two rules with the same id but
    a changed body produce different digests, while a rename preserves it.
    """
    semantic_view = {
        key: value
        for key, value in rule_raw.items()
        if key not in _NON_SEMANTIC_RULE_KEYS
    }
    return sha256_hex(canonical_json(semantic_view))


def scan_config_digest(config: Any) -> str:
    """Hash an effective scan configuration.

    Findings from scans run with materially different configurations must not
    be compared as equivalent, so the configuration is part of the
    authorization envelope.
    """
    return sha256_hex(canonical_json(config))


def normalize_snippet(snippet: str) -> str:
    """Return a whitespace-insensitive, nosem-insensitive code form.

    Ordinary formatting changes (indentation, line wrapping, added
    ``# nosemgrep`` comments) collapse to the same normalized string. A real
    edit to tokens changes it. This is a confirmation signal only.
    """
    if not snippet:
        return ""
    lines = snippet.splitlines(keepends=True)
    if lines:
        first = _NOSEM_INLINE_RE.sub("", lines[0]).rstrip()
        lines[0] = first + ("\n" if lines[0].endswith("\n") else "")
    dedented = textwrap.dedent("".join(lines)).strip()
    collapsed = _WHITESPACE_RE.sub(" ", dedented)
    return _PUNCT_SPACE_RE.sub(r"\1", collapsed)


def snippets_equivalent(left: str, right: str) -> bool:
    """True when two raw snippets match modulo ordinary formatting only."""
    return normalize_snippet(left) == normalize_snippet(right)
