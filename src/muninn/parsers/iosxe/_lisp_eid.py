"""LISP EID table headings, instance boundaries, and registration fields."""

import re
from collections.abc import Iterator
from typing import Annotated

from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._evpn import cells
from muninn.parsers.iosxe._fields import blocks, counter_value, is_placeholder
from muninn.patterns import IPV4_ADDRESS
from muninn.schema import SchemaDoc

RouterId = Annotated[str, SchemaDoc("LISP router ID.")]
InstanceId = Annotated[str, SchemaDoc("LISP instance ID (IID).")]
Endpoint = Annotated[str, SchemaDoc("LISP peer IP address and port.")]
Locator = Annotated[str, SchemaDoc("Routing locator address.")]
Site = Annotated[str, SchemaDoc("LISP site name.")]
Service = Annotated[str, SchemaDoc("Named service EID prefix.")]

_IID = r"instance-id (?P<instance_id>\d+|\*)"
INSTANCE = rf"show lisp(?: (?P<lisp_id>\d+|all))? {_IID}"
INSTANCE_DOC = "show lisp [<lisp-id>] instance-id <instance-id>"
SCOPED = (
    r"show lisp(?: (?P<lisp_id>\d+|all)| locator-table (?P<locator_table>[^\s|]+))? "
    + _IID
)
SCOPED_DOC = (
    "show lisp [<lisp-id> | locator-table <locator-table>] instance-id <instance-id>"
)
TABLE = r"show lisp eid-table (?:vrf (?P<vrf>[^\s|]+)|(?P<eid_table>(?:vlan )?[^\s|]+))"
TABLE_DOC = "show lisp eid-table {<eid-table> | vrf <vrf>}"

PRIORITY_WEIGHT = rf"(?:(?P<priority>{NUMBER})/(?P<weight>{NUMBER})|{PLACEHOLDER})"
ENDPOINT = rf"{IPV4_ADDRESS}:\d+"
IPV6_EID = r"[\da-fA-F]*:[\da-fA-F:.]+(?:/\d+)?"
IP_PREFIX = rf"(?:{IPV4_ADDRESS}|[\da-fA-F]*:[\da-fA-F:.]+)/\d{{1,3}}"
BANNER = r"Output for router lisp (\d+)(?: instance-id (\d+))?"
SERVICE_HEADER = r"for LISP (?P<router>\d+) EID-table (\S+) \(IID (?P<iid>\d+)\)"
IDENTIFIERS = (
    r"xTR-ID (?P<xtr_id>\S+)",
    r"site-ID (?P<site_id>\S+)",
    r"Domain-ID (?P<domain_id>\S+)",
    r"Multihoming-ID (?P<multihoming_id>\S+)",
)


def lines(output: str) -> list[str]:
    """Remove a LISP command echo, a trailing prompt, and banner rules."""
    body = command_body(output, r"#?sh(?:ow)? lisp .+")
    rows = [
        row.expandtabs().rstrip()
        for row in body.splitlines()
        if row.strip() and not re.fullmatch(r"={3,}", row.strip())
    ]
    if not rows:
        raise ValueError("Missing LISP output")
    return rows


def sections(
    output: str, heading: str = ""
) -> Iterator[tuple[str | None, str | None, list[str]]]:
    """Split wildcard output without assuming a router or IID for plain output."""
    rows = lines(output)
    if re.fullmatch(BANNER, " ".join(rows[0].split())):
        for banner, body in blocks(rows, r"\s*" + BANNER.replace(" ", r"\s+")):
            yield banner[1], banner[2], body
    elif heading:
        for header, data in blocks(rows, r"\s*" + heading.replace(" ", r"\s+")):
            yield None, None, [header[0], *data]
    else:
        yield None, None, rows


def tables(output: str, heading: str) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Check the router and IID in each table against any surrounding banner."""
    for router, iid, rows in sections(output, heading):
        header = expect(rows, heading)
        if (router and router != header["router"]) or (iid and iid != header["iid"]):
            raise ValueError(f"Conflicting LISP header: {header[0]}")
        yield header, rows


def expect(rows: list[str], pattern: str) -> re.Match[str]:
    """Consume one required heading or labeled line."""
    row = rows.pop(0) if rows else ""
    match = re.fullmatch(pattern, " ".join(row.split()))
    if not match:
        raise ValueError(f"Expected {pattern}, got: {row}")
    return match


def optional_count(rows: list[str], label: str) -> int | None:
    """Read a separate total line when present."""
    if not rows or not " ".join(rows[0].split()).startswith(label):
        return None
    line = expect(rows, rf"{label} ({NUMBER})")
    return counter_value(line[1], line[0])


def _wrapped(rows: list[str], start: int) -> Iterator[tuple[str, bool]]:
    """Keep even the blank cells in a continuation after a long identifier."""
    pending = iter(enumerate(rows))
    for index, row in pending:
        if len(row) >= start and len(row.split()) == 1 and index + 1 < len(rows):
            following = rows[index + 1]
            if following.startswith(" " * start):
                next(pending)
                yield row + " " + following[start:], True
                continue
        yield row, False


def _filled(row: str, width: int) -> str:
    """Separate an overflowing prefix or full-width name from the next cell."""
    first = row.split()[0]
    if len(first) <= width:
        return row
    if prefix := re.match(IP_PREFIX, first):
        if prefix.end() == len(first):
            return row
        width = prefix.end()
    return row[:width] + " " + row[width:]


def aligned(rows: list[str], header: str, pattern: str) -> Iterator[str]:
    """Keep sparse cells in their printed columns and rejoin wrapped identifiers."""
    labels = (
        r"Site\s+Name|Who\s+Last|EID\s+Prefix|Last\s+Update|"
        r"PubSub\s+State|Registering\s+ETR|\S+"
    )
    starts = [m.start() for m in re.finditer(labels, header)]
    if len(starts) < 2:
        raise ValueError(f"Invalid LISP columns: {header}")
    valid = re.compile(pattern)
    for raw, wrapped in _wrapped(rows, starts[1]):
        raw = re.sub(r"(?i)(?<!\S)not set(?!\S)", "-      ", raw)
        row = " ".join(raw.split())
        if valid.fullmatch(row):
            yield row
            continue
        if " " not in row and len(starts) > 2:
            raise ValueError(f"Incomplete LISP row: {row}")
        if not wrapped and not raw.startswith(" "):
            raw = _filled(raw, starts[1])
            row = " ".join(raw.split())
            if valid.fullmatch(row):
                yield row
                continue
        # Subscription timers can start to the right of the column label.
        sparse = " ".join(value or "-" for value in cells(raw, starts))
        yield sparse if valid.fullmatch(sparse) else row


def table(rows: list[str], heading: str, count: int | None, pattern: str) -> list[str]:
    """Keep reported totals independent of the number of rows displayed."""
    if count == 0 and not rows:
        return []
    header = rows[0] if rows else ""
    expect(rows, heading)
    if count == 0 and not rows:
        return []
    if not rows:
        raise ValueError(f"Missing rows under {heading}")
    return list(aligned(rows, header, pattern))


def present(value: str) -> bool:
    """Exclude unassigned LISP identifiers and empty RDP brackets."""
    return not is_placeholder(value) and value.casefold() not in {"unspecified", "[-]"}


def fields(
    rows: list[str], patterns: tuple[str, ...], *, counters: tuple[str, ...] = ()
) -> dict[str, object]:
    """Read sparse fields using named captures and reject unexpected rows."""
    result: dict[str, object] = {}
    seen: set[str] = set()
    for row in rows:
        text = " ".join(row.split())
        for pattern in patterns:
            if match := re.fullmatch(pattern, text):
                break
        else:
            raise ValueError(f"Unexpected LISP row: {row}")
        for key, value in match.groupdict().items():
            if value is None:
                continue
            if key in seen:
                raise ValueError(f"Repeated LISP field: {row}")
            seen.add(key)
            if present(value):
                parsed = counter_value(value, row) if key in counters else value
                result[key] = parsed
    return result


def split_at(rows: list[str], heading: str) -> tuple[list[str], list[str]]:
    """Split leading fields from an optional subsection, keeping its heading."""
    for index, row in enumerate(rows):
        if " ".join(row.split()).startswith(heading):
            return rows[:index], rows[index:]
    return rows, []
