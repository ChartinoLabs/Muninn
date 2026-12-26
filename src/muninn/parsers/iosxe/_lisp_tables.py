"""Shared IOS-XE LISP router banners and table identifiers."""

import re
from collections.abc import Iterator
from typing import Annotated

from muninn.schema import SchemaDoc

from ._fields import blocks, sparse_row
from ._security import IP_ADDRESS, NUMBER, PLACEHOLDER, Lines

RouterId = Annotated[str, SchemaDoc("Router-lisp ID.")]
InstanceId = Annotated[str, SchemaDoc("LISP instance ID.")]
Eid = Annotated[str, SchemaDoc("IP or MAC EID prefix or named service.")]
Locator = Annotated[str, SchemaDoc("Routing locator address.")]
MapServer = Annotated[str, SchemaDoc("Map-server address.")]
SiteName = Annotated[str, SchemaDoc("LISP site name.")]

ECHO = r"sh(?:ow)? (?:(?:ip|ipv6) )?lisp(?: .+)?"
PRIORITY_WEIGHT = rf"(?:{NUMBER}/{NUMBER}|{PLACEHOLDER})"
BANNER = r"Output for router lisp (\d+)(?: instance-id (\d+))?"


def reports(output: str) -> Iterator[tuple[str, str | None, Lines]]:
    """Keep wildcard instance banners separate, even when a table is disabled."""
    rows = [row for row in lisp_lines(output).rows if row.strip("=")]
    if not rows:
        raise ValueError("Missing LISP report")
    for heading, body in blocks(rows, BANNER):
        lines = Lines("\n".join(body))
        yield heading[1], heading[2], lines
        lines.finish()


def no_locator_table(lines: Lines) -> bool:
    """Consume the warning preceding site reports without a locator table."""
    if not lines.take(r"\*{3,}"):
        return False
    lines.expect(r"\*\* NO LOCATOR-TABLE CONFIGURED \*\*")
    lines.expect(r"\*{3,}")
    return True


def lisp_lines(output: str) -> Lines:
    """Accept abbreviated LISP command echoes and a trailing prompt."""
    return Lines(output, ECHO)


def router_banner(lines: Lines) -> str | None:
    """Return the optional router ID preceding a single-router report."""
    if not lines.take("=+"):
        return None
    router = lines.expect(r"Output for router lisp (\d+)")[1]
    lines.expect("=+")
    return router


def locator_rows(lines: Lines, header: str, pattern: str) -> Iterator[re.Match[str]]:
    """Keep blank cells and join an address wrapped before the other columns."""
    gaps = tuple(m.start() - 1 for m in re.finditer(r"\S+", header) if m.start())
    while re.match(rf"{IP_ADDRESS}(?:\s|$)", lines.next_line):
        row = lines.rows.popleft()
        if re.fullmatch(IP_ADDRESS, row) and lines.rows:
            row += " " + lines.rows.popleft()
        # A locator can fill its column, moving the first gap one space right.
        first = len(row.split()[0])
        separators = (first, *gaps[1:]) if first == gaps[0] + 1 else gaps
        match = re.fullmatch(pattern, sparse_row(row, separators)) or re.fullmatch(
            pattern, row
        )
        if not match:
            raise ValueError(f"Invalid locator row: {row}")
        yield match
