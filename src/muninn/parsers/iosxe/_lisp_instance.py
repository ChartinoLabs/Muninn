"""Shared IOS-XE LISP instance headings, selectors, and table fields."""

import re
from collections.abc import Iterator
from typing import Annotated

from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER, command_body
from muninn.parsers.iosxe._evpn import cells
from muninn.parsers.iosxe._fields import blocks, counter_value, is_placeholder
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS
from muninn.schema import SchemaDoc

RouterId = Annotated[str, SchemaDoc("LISP router ID.")]
InstanceId = Annotated[str, SchemaDoc("LISP instance ID (IID).")]
SiteName = Annotated[str, SchemaDoc("LISP site name.")]
EidPrefix = Annotated[str, SchemaDoc("EID prefix, including Ethernet prefixes.")]
Endpoint = Annotated[str, SchemaDoc("IP address with an optional endpoint port.")]
Locator = Annotated[str, SchemaDoc("Routing locator address.")]
MapServer = Annotated[str, SchemaDoc("Map-server address.")]

INSTANCE = r"instance-id (?P<instance_id>\d+)"
ROUTER = rf"show lisp(?: (?P<lisp_id>\d+))? {INSTANCE}"
LOCATOR = rf"show lisp locator-table (?P<locator_table>[^\s|]+) {INSTANCE}"
VLAN = r"show lisp eid-table vlan (?P<vlan>\d+)"
EID_TABLE = r"show lisp eid-table (?P<eid_table>(?:vlan )?[^\s|]+)"
IP = rf"(?:{IPV4_ADDRESS}|[a-fA-F0-9]*:[a-fA-F0-9:]+)"
EID = rf"(?:{IP}|{MAC_ADDRESS})/\d+"
PEER = rf"(?:{IPV4_ADDRESS}:\d+|[a-fA-F0-9]*:[a-fA-F0-9:]+\.\d+)"

PAIR = rf"(?:({NUMBER})/({NUMBER})|{PLACEHOLDER})"

_BANNER = r"Output for router lisp (\d+)(?: instance-id (\d+))?"


def lines(output: str) -> list[str]:
    """Strip a LISP command echo and blank lines."""
    body = command_body(output, r"sh(?:ow)? lisp .+")
    return [row.strip() for row in body.splitlines() if row.strip()]


def instances(
    output: str, pattern: str
) -> Iterator[tuple[str | None, str | None, list[str]]]:
    """Split output at optional router and instance banners."""
    rows = [line for line in lines(output) if not re.fullmatch(r"={3,}", line)]
    if not rows:
        raise ValueError("Missing LISP output")
    if not rows[0].startswith("Output for router"):
        for match, body in blocks(rows, pattern):
            yield None, None, [match[0], *body]
        return
    for banner, body in blocks(rows, _BANNER):
        if not body:
            raise ValueError(f"Missing LISP data after: {banner[0]}")
        yield banner[1], banner[2], body


def heading(
    pattern: str, line: str, router: str | None, iid: str | None
) -> re.Match[str]:
    """Check the router and IID against the enclosing banner when present."""
    match = re.fullmatch(pattern, line)
    if (
        not match
        or (router and match["router"] != router)
        or (iid and match["iid"] != iid)
    ):
        raise ValueError(f"Invalid LISP heading: {line}")
    return match


def reported(value: str) -> bool:
    """Exclude placeholders and unassigned LISP IDs."""
    return not is_placeholder(value) and value.lower() != "unspecified"


def values(**fields: str | None) -> dict[str, str]:
    """Keep reported values, excluding unassigned LISP IDs."""
    return {key: value for key, value in fields.items() if value and reported(value)}


def counts(line: str, **fields: str | None) -> dict[str, int]:
    """Read reported counters and weights."""
    return {
        key: count
        for key, value in fields.items()
        if value and (count := counter_value(value, line)) is not None
    }


def _sparse_row(header: str, starts: list[int], row: str) -> str:
    """Account for the narrower data columns in some LISP tables."""
    if "Registration" in header:
        # The same MS header also precedes rows with a 32-column prefix.
        shift = max(0, starts[1] - 32)
        starts = [0, *(start - shift for start in starts[1:])]
    elif "Last Update" in header and re.match(IP + "/", row):
        # IP sources occupy 19 or 20 columns, even under the wider MAC heading.
        shift = max(0, starts[2] - starts[1] - 19)
        starts = [*starts[:2], *(start - shift for start in starts[2:])]
    elif "Pri/Wgt" in header and "Source" in header:
        # The weight can end one space early with a full-width IPv6 locator.
        starts = [*starts[:2], *(start - 1 for start in starts[2:])]
    return " ".join(cell or "-" for cell in cells(row, starts))


def table_rows(rows: list[str], pattern: re.Pattern[str]) -> Iterator[str]:
    """Recover blank columns and wrapped addresses without splitting shifted rows."""
    starts = [
        m.start()
        for m in re.finditer(r"Fwd action|Locator status bits|Last Update|\S+", rows[0])
    ]
    pending = iter(enumerate(rows[1:], 1))
    for i, row in pending:
        if pattern.fullmatch(row):
            yield row
            continue
        if i + 1 < len(rows) and len(row) >= starts[1] - 1 and " " not in row:
            joined = row + " " + rows[i + 1]
            if pattern.fullmatch(joined) and not re.fullmatch(
                rf"{IP}|{PEER}", rows[i + 1].split()[0]
            ):
                next(pending)
                yield joined
                continue
        width = starts[1]
        first = row.split()[0]
        if len(first) > width and not re.fullmatch(rf"{PEER}|{IP}|{EID}", first):
            # A full-width address may touch the next column.
            split = row[:width] + " " + row[width:]
            if pattern.fullmatch(split):
                yield split
                continue
        aligned = _sparse_row(rows[0], starts, row)
        yield aligned if pattern.fullmatch(aligned) else row
