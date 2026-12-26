"""Shared IOS-XE LISP instance banners, EID table headings, and row readers."""

import re
from collections.abc import Iterator
from itertools import groupby
from typing import Annotated

from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER, command_body
from muninn.parsers.iosxe._evpn import cells, wrapped_rows
from muninn.parsers.iosxe._fields import is_placeholder
from muninn.parsers.iosxe._routing import blocks
from muninn.patterns import IPV4_ADDRESS
from muninn.schema import SchemaDoc

RouterId = Annotated[str, SchemaDoc("LISP router ID.")]
InstanceId = Annotated[str, SchemaDoc("LISP instance ID (IID).")]
LocatorAddress = Annotated[str, SchemaDoc("Routing locator address.")]
PublisherAddress = Annotated[str, SchemaDoc("Publisher address.")]

INSTANCE = (
    r"show lisp(?: (?P<lisp_id>\d+)| locator-table (?P<locator_table>[^|\s]+))?"
    r" instance-id (?P<instance_id>\d+)"
)
INSTANCE_DOC = (
    "show lisp [<lisp-id> | locator-table <locator-table>] instance-id <instance-id>"
)
EID = r"show lisp eid-table (?:vrf (?P<vrf>[^|\s]+)|(?P<eid_table>[^|\s]+))"
EID_DOC = "show lisp eid-table [vrf <vrf> | <eid-table>]"
FILTER = r"(?: (?P<eid>[\da-f]*:[\da-f]*:[\da-f:.]*(?:/\d+)?))?"
SCOPE = r"LISP (?P<router>\d+) EID-table vrf (?P<vrf>\S+) \(IID (?P<iid>\d+)\)"
TABLE_SCOPE = r"router lisp (?P<router>\d+) \((?P<vrf>[^)]+)\) IID (?P<iid>\d+)"
PREFERENCE = rf"(?:(?P<priority>{NUMBER})/(?P<weight>{NUMBER})|{PLACEHOLDER})"
PREFIX_ARGUMENT = r"(?P<prefix>[\da-f]*:[\da-f]*:[\da-f:.]*(?:/\d+)?)"
_IPV6 = r"[\da-fA-F]*:[\da-fA-F]*:[\da-fA-F:.]*"
PREFIX = rf"(?:{IPV4_ADDRESS}|{_IPV6})/\d+"
ADDRESS = rf"(?:{IPV4_ADDRESS}(?::\d+)?|{_IPV6})"
_BANNER = re.compile(r"Output for router lisp (\d+) instance-id (\d+)")


_HEADING = re.compile(
    r"(?:Prefix|EID Prefix|Site Name|Subscriber|Locator|PETR|Map-server)\s+"
    r"|Publisher\s+(?:Last|State)\s+"
)
_COLUMN = re.compile(
    r"Site Name|Who Last|EID Prefix|Last Update|PubSub State|Fwd action|"
    r"Locator status bits|\S+"
)


def _layout(body: str) -> Iterator[tuple[str, list[int]]]:
    """Track column starts through wrapped headings and indented details."""
    starts: list[int] = []
    rows = body.splitlines()
    for i, raw in enumerate(rows):
        line = raw.expandtabs().rstrip()
        if not line:
            continue
        if re.fullmatch(r"={3,}", line.strip()) and any(
            _BANNER.fullmatch(row.strip()) for row in rows[max(0, i - 1) : i + 2]
        ):
            continue
        if _HEADING.match(line.lstrip()):
            starts = [m.start() for m in _COLUMN.finditer(line)]
        yield line, starts


def _row(line: str, starts: list[int]) -> str:
    """Protect blank columns before collapsing spaces in aligned data rows."""
    compact = " ".join(line.split())
    if len(starts) < 2:
        return compact
    site = len(starts) == 6 and bool(re.search(rf" {PREFIX}$", line))
    if not site and not re.fullmatch(rf"(?:{ADDRESS}\*?|{PREFIX})", compact.split()[0]):
        return compact
    # When every column is present, values can shift as a field changes width.
    fields = re.split(r"\s{2,}", line.strip())
    if len(fields) == len(starts):
        return " ".join("-" if is_placeholder(value) else value for value in fields)
    # Some rows start one character before the heading above them.
    parts = cells(line, [0, *(start - 1 for start in starts[1:])])
    if " " in parts[0] or (len(starts) > 2 and not any(parts[1:])):
        return compact
    if site and not parts[0]:
        parts = parts[1:]
    return " ".join("-" if is_placeholder(part) else part for part in parts)


def lines(output: str) -> list[str]:
    """Read data without the command echo, prompt, or instance dividers."""
    body = command_body(output, r"sh(?:ow)? lisp? .+")
    return [
        _row(line, starts)
        for starts, rows in groupby(_layout(body), key=lambda item: item[1])
        for line, _ in wrapped_rows(rows, 1, 3)
    ]


def sections(
    output: str, pattern: str | None = None
) -> Iterator[tuple[str | None, str | None, list[str]]]:
    """Keep unscoped tables separate from explicitly identified instances."""
    rows = lines(output)
    if not rows:
        raise ValueError("Missing LISP output")
    if _BANNER.fullmatch(rows[0]):
        for heading, body in blocks(rows, _BANNER):
            yield heading[1], heading[2], body
    elif pattern:
        for heading, body in blocks(rows, re.compile(pattern)):
            yield None, None, [heading[0], *body]
    else:
        yield None, None, rows


def match_row(pattern: str, line: str) -> re.Match[str]:
    """Require the complete row to fit its heading."""
    match = re.fullmatch(pattern, line)
    if not match:
        raise ValueError(f"Invalid LISP row: {line}")
    return match


def scoped(output: str, pattern: str) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Check that each table agrees with its enclosing router and IID."""
    for router, iid, body in sections(output, pattern):
        if not body:
            raise ValueError(f"Missing LISP table for {router} instance-id {iid}")
        header = match_row(pattern, body[0])
        if router and (router, iid) != (header["router"], header["iid"]):
            raise ValueError(f"Conflicting LISP instance: {header[0]}")
        yield header, body[1:]


def table(rows: list[str], heading: str, count: int | None = None) -> list[str]:
    """Accept a missing table only when the summary reports zero entries."""
    if not rows and count == 0:
        return []
    if not rows or rows[0] != heading:
        raise ValueError(f"Expected {heading}, got {rows[:1]}")
    if len(rows) == 1 and count != 0:
        raise ValueError(f"No rows under {heading}")
    return rows[1:]


def values(
    match: re.Match[str], *, numbers: tuple[str, ...] = (), lists: tuple[str, ...] = ()
) -> dict[str, object]:
    """Read named fields, omitting unset IDs and retaining meaningful timers."""
    result: dict[str, object] = {}
    for key, value in match.groupdict().items():
        if (
            not value
            or is_placeholder(value)
            or value.lower() in {"unspecified", "unset"}
        ):
            continue
        if key in lists:
            result[key] = re.split(r",\s*", value)
        elif key in numbers:
            if not value.isdecimal():
                raise ValueError(f"Invalid {key}: {match[0]}")
            result[key] = int(value)
        else:
            result[key] = value
    return result


def fields(
    rows: list[str],
    patterns: tuple[str, ...],
    *,
    numbers: tuple[str, ...] = (),
    lists: tuple[str, ...] = (),
) -> dict[str, object]:
    """Read each labeled row once, rejecting unrecognized or repeated fields."""
    result: dict[str, object] = {}
    seen: set[str] = set()
    for row in rows:
        for pattern in patterns:
            if match := re.fullmatch(pattern, row):
                keys = set(match.groupdict()) or {pattern}
                if seen.intersection(keys):
                    raise ValueError(f"Duplicate LISP field: {row}")
                seen.update(keys)
                result.update(values(match, numbers=numbers, lists=lists))
                break
        else:
            raise ValueError(f"Invalid LISP field: {row}")
    return result


def affinity_ids(value: str, line: str) -> list[int]:
    """Preserve the order and multiplicity of affinity IDs."""
    if not re.fullmatch(r"\d+(?:\s*,\s*\d+)*", value):
        raise ValueError(f"Invalid affinity IDs: {line}")
    return [int(item) for item in value.split(",")]


def prefix_rows(
    rows: list[str], heading: str, count: int | None, pattern: str
) -> Iterator[re.Match[str]]:
    """Read a flat prefix table with the printed entry count."""
    for row in table(rows, heading, count):
        yield match_row(rf"({PREFIX}) {pattern}", row)
