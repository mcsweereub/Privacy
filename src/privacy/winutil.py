"""Small Windows helpers."""

from __future__ import annotations

import re


def ps_quote(s: str) -> str:
    """A PowerShell single-quoted string literal. Use it for every value put into a script."""
    # PowerShell treats the curly and low quotes as single quotes too, so each of them is doubled as well.
    return "'" + re.sub("(['\u2018\u2019\u201a\u201b])", r"\1\1", s) + "'"
