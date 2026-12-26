"""Common headings, identifiers and locator rows in IOS-XE LISP IPv4 reports."""

import re
from collections.abc import Iterator
from typing import Annotated, TypedDict, cast

from muninn.parsers.iosxe._columns import MISSING, NUMBER, is_unset
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._evpn import cells
from muninn.parsers.iosxe._fields import add, blocks, counter_value
from muninn.patterns import IPV4_ADDRESS
from muninn.schema import SchemaDoc

Router = Annotated[str, SchemaDoc("LISP process ID.")]
Instance = Annotated[str, SchemaDoc("LISP instance ID (IID).")]
Locator = Annotated[str, SchemaDoc("Routing locator address.")]
Endpoint = Annotated[
    str, SchemaDoc("LISP endpoint address including any printed port.")
]

INSTANCE = (
    r"show lisp(?: (?P<lisp_id>\d+|all))? instance-id (?P<instance_id>\d+|\*) ipv4"
)
LOCATOR = (
    r"show lisp locator-table (?P<locator_table>[^\s|]+) instance-id "
    r"(?P<instance_id>\d+|\*) ipv4"
)
TABLE = r"show lisp eid-table (?:vrf )?(?P<eid_table>[^\s|]+) ipv4"
EID = rf"{IPV4_ADDRESS}(?:/\d{{1,2}})?"
ADDRESS = rf"(?:{IPV4_ADDRESS}|[\da-fA-F]*:[\da-fA-F:]+)"
ENDPOINT = rf"{ADDRESS}(?:[:.]\d+)?"
EID_TABLE = r"EID-table (?:vrf )?(\S+) \(IID (\d+)\)"
_BANNER = r"Output for router lisp (\d+)(?: instance-id (\d+))?"


_LABEL = re.compile(r"Site Name|Who Last|EID Prefix|PubSub State|\S+")


def table_rows(header: str, rows: list[str]) -> Iterator[tuple[str, list[str]]]:
    """Keep empty cells and join wrapped site names and publisher addresses."""
    starts = [m.start() for m in _LABEL.finditer(header)]
    pending = iter(enumerate(rows))
    for i, line in pending:
        if (
            len(line.split()) == 1
            and len(line) >= starts[1] - 1
            and i + 1 < len(rows)
            and rows[i + 1].startswith(" " * starts[1])
        ):
            line += " " + next(pending)[1][starts[1] :]
        yield line, _columns(line, starts)


def _columns(line: str, starts: list[int]) -> list[str]:
    # A full-width name can touch the following timer.
    boundary = starts[1]
    if re.fullmatch(r"\S\S", line[boundary - 1 : boundary + 1]) and re.match(
        r"\s\S", line[starts[2] - 1 :]
    ):
        return [
            line[a:b].strip() for a, b in zip(starts, [*starts[1:], None], strict=True)
        ]
    # Full rows may have shifted when a value overflows its column.
    values = re.split(r"\s{2,}", line)
    if len(values) == len(starts):
        return values
    tokens = list(re.finditer(r"\S+", line))
    if len(tokens) == len(starts) and (
        tokens[-1].start() not in starts
        or tokens[-1].start() - starts[-1] == tokens[-2].start() - starts[-2] != 0
    ):
        return [token[0] for token in tokens]
    return cells(line, starts)


def _detail_rows(lines: list[str]) -> Iterator[str]:
    """Restore missing locator columns before folding whitespace in detail lines."""
    offsets: list[int] = []
    width = 0
    for raw in lines:
        line = " ".join(raw.split())
        if line.startswith(("Locator ", "PETR ")) and "Pri/Wgt" in line:
            offsets = [m.start() for m in re.finditer(r"Registering ETR|\S+", raw)]
            # The Scope column contains two words, e.g. "IPv4 none".
            width = len(offsets) + int("Scope" in line)
        elif 1 < len(line.split()) < width and re.fullmatch(
            rf"{ADDRESS}\*?", line.split()[0]
        ):
            values = cells(raw, offsets)
            # Only fill gaps between printed cells. A short row must still fail.
            while not values[-1]:
                values.pop()
            line = " ".join(value or "-" for value in values)
        yield line


def reports(
    output: str, *, aligned: bool = False
) -> Iterator[tuple[str | None, str | None, list[str]]]:
    """Keep each wildcard section separate and leave absent IDs unassigned."""
    body = command_body(output, r"sh(?:ow)? lisp .+")
    rows = [
        line.expandtabs().rstrip()
        for line in body.splitlines()
        if line.strip() and not re.fullmatch(r"={3,}", line.strip())
    ]
    if not aligned:
        rows = list(_detail_rows(rows))
    if not rows:
        raise ValueError("Missing LISP report")
    if not re.fullmatch(_BANNER, rows[0]):
        yield None, None, rows
        return
    for header, lines in blocks(rows, _BANNER):
        if not lines:
            raise ValueError(f"Missing report after {header[0]}")
        yield header[1], header[2], lines


def expect(pattern: str, line: str) -> re.Match[str]:
    """Require a full row and report the offending text."""
    if match := re.fullmatch(pattern, line):
        return match
    raise ValueError(f"Unexpected LISP row: {line}")


def publication_tables(
    output: str, *, aligned: bool = False
) -> Iterator[tuple[str, str, str, list[str]]]:
    """Read the process, instance and EID table on publication reports."""
    for _, _, rows in reports(output, aligned=aligned):
        header = expect(rf"Publication Information for LISP (\d+) {EID_TABLE}", rows[0])
        if len(rows) == 1:
            raise ValueError(f"Missing data after {rows[0]}")
        yield header[1], header[3], header[2], rows[1:]


def split_at(
    rows: list[str], marker: str | tuple[str, ...]
) -> tuple[list[str], list[str]]:
    """Split before the first matching row, leaving optional sections absent."""
    for i, line in enumerate(rows):
        if line.startswith(marker):
            return rows[:i], rows[i:]
    return rows, []


def present(value: str) -> bool:
    """Exclude unset LISP identifiers and empty columns."""
    return not is_unset(value) and value.lower() not in {"unspecified", "unset", "?"}


def attributes(
    rows: list[str], patterns: tuple[str, ...], numbers: set[str]
) -> dict[str, object]:
    """Read labeled fields and reject repeated or unrecognized attributes."""
    fields: dict[str, object] = {}
    for line in rows:
        for pattern in patterns:
            if match := re.fullmatch(pattern, line):
                break
        else:
            raise ValueError(f"Unexpected attribute: {line}")
        for name, value in match.groupdict().items():
            if value is None or not present(value):
                continue
            parsed = counter_value(value, line) if name in numbers else value
            add(fields, name, parsed, line)
    return fields


IDENTIFIERS = (
    r"xTR-ID (?P<xtr_id>\S+)",
    r"site-ID (?P<site_id>\S+)",
    r"Domain-ID (?P<domain_id>\S+)",
    r"Multihoming-ID (?P<multihoming_id>\S+)",
)
PUBLISH_MODE = (
    r"Publish-mode:? (?P<publish_mode>\S+)"
    rf"(?: instance-id (?P<publish_instance_id>{NUMBER}))?"
)


class Identifiers(TypedDict, total=False):
    """Site, domain and publication identifiers."""

    xtr_id: str
    site_id: str
    domain_id: str
    multihoming_id: str


class PublishedLocator(TypedDict, total=False):
    """Locator advertised by a publisher."""

    priority: int
    weight: int
    state: str
    encap_iid: str
    rdp: str
    affinity_ids: list[str]


def affinity_ids(rows: list[str]) -> list[str]:
    """Preserve the order and multiplicity of reported affinity IDs."""
    if not rows:
        return []
    if len(rows) > 1:
        raise ValueError(f"Unexpected locator attribute: {rows[1]}")
    ids = expect(rf"Affinity-id: ({NUMBER}(?: *, *{NUMBER})*)", rows[0])[1]
    return [value for value in re.split(r" *, *", ids) if present(value)]


PRIORITY_WEIGHT = rf"(?:(?P<priority>{NUMBER})/(?P<weight>{NUMBER})|{MISSING})"


def published_locators(rows: list[str]) -> dict[str, PublishedLocator]:
    """Parse a publisher's locator table and optional affinity lines."""
    expect(r"Locator Pri/Wgt State Encap-IID(?: RDP)?", rows[0])
    pattern = (
        rf"({ADDRESS}) {PRIORITY_WEIGHT} (?P<state>\S+)"
        rf"(?: (?P<encap_iid>{NUMBER}))?"
    )
    if rows[0].endswith(" RDP"):
        pattern += r"(?: \[(?P<rdp>[^\]]+)\])?"
    locators: dict[str, PublishedLocator] = {}
    for row, details in blocks(rows[1:], pattern):
        entry = cast(
            PublishedLocator, attributes([row[0]], (pattern,), {"priority", "weight"})
        )
        if ids := affinity_ids(details):
            entry["affinity_ids"] = ids
        add(locators, row[1], entry, row[0])
    if not locators:
        raise ValueError(f"No locators after {rows[0]}")
    return locators
