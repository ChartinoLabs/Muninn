"""Shared field handling for IOS-XE QFP NAT datapath records."""

import re
from collections.abc import Iterator
from typing import Annotated

from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._nat64 import missing
from muninn.schema import SchemaDoc

VrfId = Annotated[str, SchemaDoc("VRF ID in the notation printed by QFP.")]
Protocol = Annotated[str, SchemaDoc("Protocol name or number.")]
HEX = r"0x[\da-fA-F]+"


def records(output: str, *continuations: str) -> Iterator[str]:
    """Keep optional detail lines with the preceding record for full matching."""
    record = ""
    for raw in cli_lines(output):
        line = " ".join(raw.split())
        if record and line.startswith(continuations):
            record += " " + line
        else:
            if record:
                yield record
            record = line
    if record:
        yield record


def fields(
    row: re.Match[str], *text_keys: str, exclude: tuple[str, ...] = ()
) -> dict[str, int | str]:
    """Read named fields, preserving hex values, labels, and scaled quantities.

    Patterns constrain numeric fields. Exclude the identifiers that
    the caller uses as dictionary keys.
    """
    return {
        key: int(value) if value.isdecimal() and key not in text_keys else value
        for key, value in row.groupdict().items()
        if key not in exclude and not missing(value)
    }
