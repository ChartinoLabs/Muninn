"""Common ACL headings in NX-OS entry and summary output."""

import re
from collections.abc import Iterator
from typing import Annotated

from muninn.parsers.nxos._cli import lines
from muninn.schema import SchemaDoc

AccessListName = Annotated[str, SchemaDoc("Access list name or number.")]

_HEADER = re.compile(r"(\S+) (?:access list|ACL) (\S+)(?:\s+(Statistics \S+))?")


def acl_blocks(output: str) -> Iterator[tuple[str, str, list[str]]]:
    """Group rows under their printed family and ACL name."""
    heading: re.Match[str] | None = None
    rows: list[str] = []
    for line in lines(output, r"show access-lists?(?: \S+)?"):
        if match := _HEADER.fullmatch(line):
            if heading:
                yield heading[1], heading[2], rows
            heading = match
            rows = [match[3]] if match[3] else []
        elif heading:
            rows.append(line)
        elif line not in {
            "+++ executing command 'show access-lists summary' +++",
            "show access-lists summary",
        }:
            raise ValueError(f"Expected access list heading: {line}")
    if not heading:
        raise ValueError("No access lists found")
    yield heading[1], heading[2], rows
