"""Shared IOS-XE LISP site, subscription, and instance report layouts."""

import re
from collections.abc import Iterable, Iterator
from typing import Annotated, TypedDict

from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fields import (
    blocks,
    cli_lines,
    counter_value,
    is_placeholder,
)
from muninn.parsers.iosxe._security import IP_ADDRESS
from muninn.patterns import MAC_ADDRESS
from muninn.schema import SchemaDoc

from ._evpn import cells
from ._lisp_tables import BANNER

Subscriber = Annotated[str, SchemaDoc("Subscriber address and port.")]
Endpoint = Annotated[str, SchemaDoc("Peer IP address with an optional port.")]

# A word used as a command selector cannot also be an EID or a name.
NAME = (
    r"(?!(?:address-resolution|reverse-address-resolution|config-propagation|detail|"
    r"summary|subscription|subscriber|registration-history|extranet-policy|"
    r"silent-host-detection|etr-address|name|internal|statistics|vrf|vlan|"
    r"database|map-cache|publication|publisher|server|service|smr|all|"
    r"locator-table|eid-table|instance-id|dynamic-eid|rloc|members|away|"
    r"capability|decapsulation|dn|eid|eid-watch|established|extranet|filter|"
    r"forwarding|known-locators|multihoming|platform|prefix-list|redundancy|"
    r"remote|remote-locator-set|route-import|session|site|site-id|state|"
    r"ipv4|ipv6|ethernet|named-services|\*)(?: |$))[^\s|]+"
)
# Keep the older NAME registrations compatible with names such as "interface".
SCOPE_NAME = rf"(?!(?:interface|default-etrs|any-mac)(?: |$)){NAME}"
SERVICE = r"(?P<service>ipv4|ipv6|ethernet|named-services)"
IP_AF = r"(?P<address_family>ipv4|ipv6)"
AF = r"(?P<address_family>ipv4|ipv6|ethernet)"
IP_PREFIX = rf"{IP_ADDRESS}/\d{{1,3}}"
IP_EID = rf"{IP_ADDRESS}(?:/\d{{1,3}})?"
MAC_EID = rf"{MAC_ADDRESS}(?:/\d+)?"
ENDPOINT = rf"{IP_ADDRESS}(?:[:.]\d+)?"

IID = r"instance-id (?P<instance_id>\d+|\*)"
INSTANCE = rf"show lisp(?: (?P<lisp_id>\d+|all))? {IID}"
INSTANCE_DOC = "show lisp [<lisp-id>] instance-id <instance-id>"
SCOPED = (
    rf"show lisp(?: (?P<lisp_id>\d+|all)| locator-table (?P<locator_table>{NAME}))? "
    + IID
)
SCOPED_DOC = (
    "show lisp [<lisp-id> | locator-table <locator-table>] instance-id <instance-id>"
)
TABLE = rf"show lisp eid-table (?:vrf (?P<vrf>{NAME})|(?P<eid_table>vlan \d+|{NAME}))"
TABLE_DOC = "show lisp eid-table {<eid-table> | vrf <vrf>}"

ADDRESS = rf"(?:{IP_ADDRESS}|{MAC_ADDRESS})"
VLAN = r"show lisp eid-table vlan (?P<vlan>\d+)"
NUMBERED_INSTANCE = r"instance-id (?P<instance_id>\d+)"
ROUTER = rf"show lisp(?: (?P<lisp_id>\d+))? {NUMBERED_INSTANCE}"
LOCATOR = rf"show lisp locator-table (?P<locator_table>{NAME}) {NUMBERED_INSTANCE}"

SINGLE_INSTANCE = rf"(?!show lisp all ){SCOPED}"

AGE = rf"(?:{PLACEHOLDER}|(?i:never)|\d[\w:.]*)"
MS_HEADER = rf"LISP MS EID Subscriptions for LISP (\d+) IID (\d+), ({NUMBER}) entries"
EID_HEADER = (
    r"LISP EID Subscriptions for LISP (\d+) EID-table (N/A|Vlan \d+|vrf \S+) "
    rf"\(IID (\d+)\), ({NUMBER}) entries"
)


def lines(output: str, *, aligned: bool = False) -> list[str]:
    """Handle abbreviated, clipped and prompt-prefixed LISP commands."""
    rows = cli_lines(output, aligned=True)
    if rows and "%UNICON-INFO:" in rows[0]:
        rows = cli_lines("\n".join(rows[1:]), aligned=True)
    if rows and re.fullmatch(r"[\w.-]+[>#]", rows[0].strip()):
        rows = cli_lines("\n".join(rows[1:]), aligned=True)
    if rows and re.match(
        r"(?:\S*[>#]\s*)?(?:(?:sh(?:ow)?|how)\s+lisp?\s+|\$(?: |ocator-table ))",
        rows[0].strip(),
        re.I,
    ):
        rows.pop(0)
    if not rows:
        raise ValueError("Missing LISP report")
    return rows if aligned else [row.strip() for row in rows]


def sections(
    output: str, heading: str = "", *, aligned: bool = True
) -> Iterator[tuple[str | None, str | None, list[str]]]:
    """Split router banners or repeated table headings without assigning absent IDs."""
    rows = lines(output, aligned=aligned)
    if any(re.fullmatch(BANNER, row.strip()) for row in rows):
        # The divider can touch the first heading in router reports.
        rows = [row.lstrip("=") for row in rows if row.strip(" =")]
        for banner, body in blocks(rows, r"\s*" + BANNER):
            yield banner[1], banner[2], body
    elif heading:
        for header, data in blocks(rows, r"\s*" + heading):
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
            if following.startswith(" "):
                next(pending)
                yield (
                    row
                    + " "
                    + following[min(start, len(following) - len(following.lstrip())) :],
                    True,
                )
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


def _sparse(raw: str, header: str, starts: list[int], valid: re.Pattern[str]) -> str:
    """IP rows may use narrower columns than the subscription heading."""
    if "Registration" in header:
        shift = max(0, starts[1] - 32)
        adjusted = [0, *(start - shift for start in starts[1:])]
        # Try the printed columns first. IPv6 timers can run to the right.
        candidates = (starts, adjusted)
    elif "Source" in header and re.match(IP_PREFIX, raw):
        shift = max(0, starts[2] - starts[1] - 19)
        adjusted = [*starts[:2], *(start - shift for start in starts[2:])]
        candidates = (adjusted, starts)
    else:
        candidates = (starts,)
    for columns in candidates:
        sparse = " ".join(value or "-" for value in cells(raw, columns))
        if valid.fullmatch(sparse):
            return sparse
    return " ".join(raw.split())


def aligned(rows: list[str], header: str, pattern: str) -> Iterator[str]:
    """Keep sparse cells in their printed columns and rejoin wrapped identifiers."""
    labels = (
        r"Site\s+Name|Who\s+Last|EID\s+Prefix|Last\s+Update|"
        r"Dyn-EID Name|Fwd action|Locator status bits|PubSub\s+State|Registering\s+"
        r"ETR|\S+"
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
        if wrapped:
            offset = len(raw.split()[0]) + 1 - starts[1]
            yield _sparse(
                raw, header, [0, *(start + offset for start in starts[1:])], valid
            )
            continue
        # Subscription timers can start to the right of the column label.
        yield _sparse(raw, header, starts, valid)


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


def present(value: str | None) -> bool:
    """Exclude unassigned LISP identifiers and empty RDP brackets."""
    if not value or is_placeholder(value):
        return False
    return value.casefold() not in {"unspecified", "unset", "[-]"}


def split_at(
    rows: list[str], heading: str | tuple[str, ...]
) -> tuple[list[str], list[str]]:
    """Split leading fields from an optional subsection, keeping its heading."""
    for index, row in enumerate(rows):
        if " ".join(row.split()).startswith(heading):
            return rows[:index], rows[index:]
    return rows, []


def match_row(pattern: str, line: str) -> re.Match[str]:
    """Include the entire offending line on a structural error."""
    match = re.fullmatch(pattern, line)
    if not match:
        raise ValueError(f"Unexpected LISP row: {line}")
    return match


def heading(rows: list[str], expected: str) -> str:
    """Consume an aligned table heading or report the unexpected row."""
    if not rows or " ".join(rows[0].split()) != expected:
        raise ValueError(f"Expected {expected}, got {rows[:1]}")
    return rows.pop(0)


def table_rows(
    rows: list[str], header: str, *columns: str, name_columns: int = 1
) -> Iterator[str]:
    """Use the printed column positions for blanks and wrapped identifiers."""
    starts = tuple(header.index(column) for column in columns)
    remaining = iter(rows)
    for line in remaining:
        for index in range(name_columns):
            fields = line.split()
            width = starts[index] - (starts[index - 1] if index else 0)
            if len(fields) == index + 1 and len(fields[-1]) >= width:
                line += " " + next(remaining, "").strip()
        yield aligned_row(line, starts)


def aligned_row(line: str, starts: tuple[int, ...]) -> str:
    """Mark blanks in an aligned row, leaving compact rows intact."""
    # Scope and state can span multiple words, including when a neighbor is blank.
    if any(line[i - 1 : i].strip() for i in starts[1:]):
        return line.strip()
    cells = [
        line[start:end].strip()
        for start, end in zip((0, *starts), (*starts, len(line)), strict=True)
    ]
    if " " in cells[0] or any("  " in cell for cell in cells) or not any(cells[1:]):
        return line.strip()
    # A full first column can abut the next value. Longer addresses can
    # also overflow it, so only split a joined pair in a complete row.
    boundary = starts[0]
    if " " not in line[boundary - 1 : boundary + 1]:
        if not all(cells) or " " in cells[1]:
            return line.strip()
    elif all(cells):
        return line.strip()
    return " ".join(cell or "-" for cell in cells)


class EntryCount(TypedDict, total=False):
    """Number of entries printed in a report header."""

    entries: int


def entry_count(count: str, header: str, rows: list[str]) -> EntryCount:
    """Keep the reported count independent of any filtering."""
    number = counter_value(count, header)
    if not rows and number != 0:
        raise ValueError(f"Missing entries after {header}")
    return EntryCount(entries=number) if number is not None else EntryCount()


def check_scope(
    router: str | None,
    iid: str | None,
    reported_router: str | None,
    reported_iid: str,
    line: str,
) -> None:
    """Check repeated identifiers against their enclosing section."""
    if (router and reported_router and router != reported_router) or (
        iid and iid != reported_iid
    ):
        raise ValueError(f"Conflicting LISP identifiers: {line}")


def values(
    match: re.Match[str], *, numbers: tuple[str, ...] = (), lists: tuple[str, ...] = ()
) -> dict[str, object]:
    """Read named fields, omitting unset IDs and retaining meaningful timers."""
    result: dict[str, object] = {}
    for key, value in match.groupdict().items():
        if not value or not present(value):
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
    for raw in rows:
        row = " ".join(raw.split())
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


_LABEL = re.compile(r"Site Name|Who Last|EID Prefix|PubSub State|Last Update|\S+")


def labeled_rows(header: str, rows: list[str]) -> Iterator[tuple[str, list[str]]]:
    """Keep empty cells and join wrapped site names and publisher addresses."""
    starts = [m.start() for m in _LABEL.finditer(header)]
    pending = iter(enumerate(rows))
    for i, line in pending:
        if (
            len(line.split()) == 1
            and len(line) > 0
            and i + 1 < len(rows)
            and rows[i + 1].startswith(" " * starts[1])
        ):
            line = line.ljust(starts[1]) + next(pending)[1][starts[1] :]
        if len(line.split()) == 1 and i + 1 < len(rows) and rows[i + 1].startswith(" "):
            line += " " + next(pending)[1].strip()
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


def reports(output: str) -> Iterator[tuple[str | None, str | None, list[str]]]:
    """Require a body under every printed report banner."""
    for router, iid, rows in sections(output, aligned=False):
        if not rows:
            raise ValueError(f"Missing report for router {router} IID {iid}")
        yield router, iid, rows


def dynamic_tables(
    output: str, kind: str
) -> Iterator[tuple[str, str, str | None, list[str]]]:
    """Read dynamic-EID headings with or without an EID-table VRF."""
    pattern = (
        rf"LISP Dynamic EID {kind} for router (\d+), IID (\d+)"
        r'(?:, EID-table VRF "([^"]+)")?'
    )
    for router, iid, lines in sections(
        output, heading=pattern, aligned=kind == "Summary"
    ):
        if not lines:
            raise ValueError(f"Missing dynamic EID data for {router} IID {iid}")
        if not (header := re.fullmatch(pattern, lines[0])):
            raise ValueError(f"Invalid dynamic-EID heading: {lines[0]}")
        check_scope(router, iid, header[1], header[2], lines[0])
        yield header[1], header[2], header[3], lines[1:]


def table_lines(rows: Iterable[str], width: int) -> Iterator[str]:
    """Join a long first column printed alone above the remaining cells."""
    lines = iter(rows)
    for raw in lines:
        line = raw.strip()
        if len(line) >= width - 1 and " " not in line:
            line += " " + next(lines, "").strip()
            yield line
        else:
            yield raw


def router_id(banner: str | None, line: str) -> str:
    """Check the printed ID against the banner, when present."""
    match = re.fullmatch(r"Router-lisp ID:\s+(\d+)", line)
    if not match or (banner is not None and match[1] != banner):
        raise ValueError(f"Invalid LISP router ID: {line}")
    return match[1]
