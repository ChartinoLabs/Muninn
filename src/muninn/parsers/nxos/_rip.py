"""Process headings shared by NX-OS RIP commands."""

import re
from collections.abc import Iterator
from typing import Annotated

from muninn.schema import SchemaDoc

from ._routing import blocks

RipProcessName = Annotated[str, SchemaDoc("RIP process name.")]
PROCESS = re.compile(r'Process Name "([^"]+)" VRF "([^"]+)"')


def tables(lines: list[str], title: str) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Validate the table heading under each RIP process."""
    for header, body in blocks(lines, PROCESS):
        if not body or body[0] != title:
            raise ValueError(f"Expected {title} after {header[0]}: {body[:1]}")
        yield header, body[1:]
