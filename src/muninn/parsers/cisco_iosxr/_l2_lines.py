"""Read IOS-XR Layer 2 captures with command banners and prompts."""

import re
from typing import cast

from ._cli_lines import Lines, placeholder


def l2_lines(output: str) -> Lines:
    """Remove only the initial logging banner and a final stand-alone prompt."""
    text = re.sub(r"^\s*\+\+\+ .*executing command .+ \+\+\+\s*", "", output)
    return Lines(re.sub(r"(?m)^\s*\S+#\s*\Z", "", text))


def number(value: str, line: str) -> int:
    """Report the whole CLI row for an invalid numeric field."""
    if not value.isdigit():
        raise ValueError(line)
    return int(value)


def gateway_fields(
    lines: Lines, entry: object, fields: tuple[tuple[str, str, type], ...]
) -> None:
    """Read the ordered, optional fields of an MST or PVST gateway."""
    for label, key, kind in fields:
        row = lines.take(rf"{label}\s+(.+)")
        if row and not placeholder(row[1]):
            cast(dict[str, object], entry)[key] = (
                number(row[1], row[0]) if kind is int else row[1]
            )
