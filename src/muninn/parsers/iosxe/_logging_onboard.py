"""Read IOS-XE onboard logging reports."""

from typing import Annotated

from muninn.parsers.iosxe._cli import command_body
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.schema import SchemaDoc

Timestamp = Annotated[str, SchemaDoc("Date and time of the log entry.")]


def report_lines(output: str, *, aligned: bool = False) -> list[str]:
    """Remove the initial echo, blank lines, and horizontal rules."""
    body = command_body(output, r"sh(?:ow)? logging onboard .+")
    return [
        raw.expandtabs().rstrip() if aligned else line
        for raw in body.splitlines()
        if (line := raw.strip()) and not SEPARATOR_DASH_RE.fullmatch(line)
    ]


def table_rows(output: str, *headers: str, aligned: bool = False) -> list[str]:
    """Require the column headings and data for a single onboard table."""
    lines = report_lines(output, aligned=aligned)
    for heading in headers:
        if not lines or " ".join(lines[0].split()) != heading:
            raise ValueError(f"Expected {heading}, got {lines[:1]}")
        lines.pop(0)
    if not lines:
        raise ValueError(f"No data under {headers[-1]}")
    return lines
