"""Comware link aggregation headings and LACP system identifiers."""

import re

from muninn.parsers.hp_comware._comware_fields import lines

AGGREGATE = re.compile(r"Aggregat(?:e|ion) Interface:\s*(\S+)")
SYSTEM = re.compile(r"(0x[\da-fA-F]+),\s*(\S+)")


def aggregation_rows(output: str) -> list[str]:
    """Remove the leading legend without consuming group or member data."""
    rows = lines(output)
    while rows and re.match(
        r"(?:Loadsharing Type: \S+ --|Port Status:|Port: |Flags:|[DG] -- )", rows[0]
    ):
        rows.pop(0)
    return rows
