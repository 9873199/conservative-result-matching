"""Exceptions raised when a baseline document cannot be trusted or used.

These errors intentionally do *not* fall back to permissive matching: a
rejected baseline means the scan proceeds with every current finding treated
as brand new, which is the safe default.
"""

from semgrep.error import SemgrepError


class BaselineAuthorizationError(SemgrepError):
    """The baseline document fails an authorization / integrity check.

    Raised for a missing or mismatched repository identity, an incompatible
    format version, or a malformed top-level envelope. Such a document must
    never be treated as an authorized baseline.
    """


class BaselineValidationError(SemgrepError):
    """The baseline document is structurally invalid.

    Raised when an individual record lacks required fields, carries values of
    the wrong type, or references a path that escapes the repository root.
    """
