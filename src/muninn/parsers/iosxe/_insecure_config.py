"""Shared layout of IOS-XE insecure configuration and profile reports."""

import re
from typing import TypedDict

from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._security import Lines


class Finding(TypedDict):
    """Explanation and suggested remediation printed for a command."""

    description: str
    reason: str
    remediation: str


def report_lines(output: str) -> Lines:
    """Remove the report borders, preserving pipe characters within values."""
    rows = cli_lines(output)
    return Lines(
        "\n".join(
            row for row in rows if not re.fullmatch(r"\+?=+|\+-+|\|-+\|-+\|", row)
        )
    )


def details(lines: Lines) -> Finding:
    """Read the three explanatory fields common to each entry."""
    return Finding(
        description=lines.expect(r"\|\s+Description:\s+(.+)")[1],
        reason=lines.expect(r"\|\s+Reason:\s+(.+)")[1],
        remediation=lines.expect(r"\|\s+Remediation:\s+(.+)")[1],
    )
