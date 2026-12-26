"""Shared IOS-XE LISP router banners and table identifiers."""

import re
from collections.abc import Iterator
from typing import Annotated

from muninn.patterns import IPV4_ADDRESS
from muninn.schema import SchemaDoc

from ._fields import blocks, sparse_row
from ._security import IP_ADDRESS, NUMBER, PLACEHOLDER, Lines

RouterId = Annotated[str, SchemaDoc("Router-lisp ID.")]
InstanceId = Annotated[str, SchemaDoc("LISP instance ID.")]
Eid = Annotated[str, SchemaDoc("IP or MAC EID prefix or named service.")]
Locator = Annotated[str, SchemaDoc("Routing locator address.")]
MapServer = Annotated[str, SchemaDoc("Map-server address.")]
SiteName = Annotated[str, SchemaDoc("LISP site name.")]

SiteId = Annotated[str, SchemaDoc("L2 multihoming site ID.")]
DynamicName = Annotated[str, SchemaDoc("Dynamic-EID name.")]
# The port follows a colon on IPv4 endpoints and a dot on IPv6 endpoints.
ETR_ENDPOINT = rf"(?:{IPV4_ADDRESS}:|[\da-fA-F]*:[\da-fA-F:]+\.)\d+"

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


def _fill_blanks(line: str, columns: list[re.Match[str]]) -> str:
    """Use the printed column positions only when the row is still aligned."""
    values = list(re.finditer(r"\S+(?: \S+)*", line))
    if not 1 < len(values) < len(columns):
        return line
    cells = [""] * len(columns)
    for value in values:
        start = value.start()
        i = min(
            range(len(columns)), key=lambda i, pos=start: abs(columns[i].start() - pos)
        )
        if cells[i]:
            return line
        cells[i] = value[0]
    empty = {"Pri/Wgt": "-/-", "Scope": "- -", "RDP": "[-]"}
    for i, column in enumerate(columns[1:], 1):
        if not cells[i]:
            cells[i] = empty.get(column[0], "-")
    return " ".join(cells)


def table_rows(
    lines: Lines, header: str, pattern: str, *, aligned: bool = False
) -> Iterator[re.Match[str]]:
    """Keep blank cells distinct from compact rows and wrapped addresses."""
    labels = r"\S+" if aligned else r"Registering ETR|\S+(?: \S+)*"
    columns = list(re.finditer(labels, header))
    while lines.rows:
        line = lines.next_line
        if len(lines.rows) > 1 and re.fullmatch(IP_ADDRESS, line):
            if wrapped := re.fullmatch(pattern, f"{line} {lines.rows[1]}"):
                lines.rows.popleft()
                lines.rows.popleft()
                yield wrapped
                continue
        # A blank source can look like the first word of a compound state.
        gaps = tuple(column.start() - 1 for column in columns[1:])
        first = len(line.split()[0])
        if gaps and first == gaps[0] + 1:
            gaps = (first, *gaps[1:])
        # Some database rows start the state one space before its label.
        if (
            aligned
            and columns[-2][0] == "Source"
            and line[gaps[-1] - 1 : gaps[-1]] == " "
        ):
            gaps = (*gaps[:-1], gaps[-1] - 1)
        sparse = sparse_row(line, gaps)
        candidates = (sparse, line) if aligned else (line, sparse)
        row = re.fullmatch(pattern, candidates[0]) or re.fullmatch(
            pattern, candidates[1]
        )
        if not row:
            row = re.fullmatch(pattern, _fill_blanks(line, columns))
        if not row:
            break
        lines.rows.popleft()
        yield row


def locator_rows(lines: Lines, header: str, pattern: str) -> Iterator[re.Match[str]]:
    """Reject a malformed locator before moving to a new section."""
    yield from table_rows(lines, header, pattern, aligned=True)
    if re.match(rf"{IP_ADDRESS}(?:\s|$)", lines.next_line):
        raise ValueError(f"Invalid locator row: {lines.next_line}")
