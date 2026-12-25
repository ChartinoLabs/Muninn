"""Section and table handling shared by IOS-XE OSPF commands."""

import re
from collections.abc import Iterable, Iterator, Mapping
from typing import Annotated

from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, SEPARATOR_DASH_SPACE_RE
from muninn.schema import SchemaDoc

RouterId = Annotated[str, SchemaDoc("OSPF router ID.")]
TopologyId = Annotated[str, SchemaDoc("OSPF multi-topology ID (MTID).")]

_PROCESS = re.compile(
    rf"OSPF Router with ID\s*\(({IPV4_ADDRESS})\)\s*\(Process ID (\d+)\)"
)
_TOPOLOGY = re.compile(r"(.+) Topology \(MTID (\d+)\)")
_PREAMBLE = re.compile(
    r"(?:\S+[#>]\s*)?sh(?:ow)? ip ospf .+|Load for five secs: .+|Time source is .+"
)


def check_key(entries: Mapping[str, object], key: str, line: str) -> None:
    """Reject repeated identifiers before inserting a row."""
    if key in entries:
        raise ValueError(f"Duplicate OSPF entry: {line}")


def sections(
    lines: Iterable[str], header: re.Pattern[str]
) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Split lines at matching headings, rejecting any orphan rows."""
    current = None
    rows: list[str] = []
    for line in lines:
        if match := header.fullmatch(line):
            if current:
                yield current, rows
            current, rows = match, []
        elif current:
            rows.append(line)
        else:
            raise ValueError(f"Expected OSPF heading, got: {line}")
    if not current:
        raise ValueError("Missing OSPF heading")
    yield current, rows


def content_lines(output: str) -> list[str]:
    """Remove the session preamble and trailing prompt only at the boundaries."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    while lines and _PREAMBLE.fullmatch(lines[0]):
        lines.pop(0)
    if lines and re.fullmatch(r"\S+[#>]", lines[-1]):
        lines.pop()
    return lines


def processes(output: str) -> Iterator[tuple[str, str, list[str]]]:
    """Yield process ID, router ID, and lines for each OSPF process."""
    lines = content_lines(output)
    seen: set[str] = set()
    for header, rows in sections(lines, _PROCESS):
        router_id, pid = header.groups()
        if pid in seen:
            raise ValueError(f"Duplicate OSPF process: {header[0]}")
        seen.add(pid)
        yield pid, router_id, rows


def table_rows(lines: list[str], *headings: str) -> list[str]:
    """Consume a table's legend, headings, and separator before the data."""
    for index, label in enumerate(headings):
        if index >= len(lines):
            raise ValueError(f"Missing OSPF table heading {label!r}")
        if " ".join(lines[index].split()) != label:
            raise ValueError(f"Unexpected OSPF table heading: {lines[index]}")
    rows = lines[len(headings) :]
    if rows and SEPARATOR_DASH_SPACE_RE.fullmatch(rows[0]):
        rows = rows[1:]
    if not rows:
        raise ValueError(f"No rows after {headings[-1]}")
    return rows


def topologies(lines: list[str]) -> Iterator[tuple[str, str, list[str]]]:
    """Yield RIB topology IDs, names, and table contents."""
    seen: set[str] = set()
    for header, rows in sections(lines, _TOPOLOGY):
        name, mtid = header.groups()
        if mtid in seen:
            raise ValueError(f"Duplicate OSPF topology: {header[0]}")
        seen.add(mtid)
        yield mtid, name, rows


PLACEHOLDER = r"(?i:--?|n/a|none|not set|unknown)"
NUMBER = rf"(?:\d+|{PLACEHOLDER})"
ADDRESS = rf"(?:{IPV4_ADDRESS}|{PLACEHOLDER})"
BACKUP = rf"(?:\s+({ADDRESS}))?(?:\s+({INTERFACE_NAME}|{PLACEHOLDER}))?"


def reported(value: str | None) -> bool:
    """Check for an omitted value or an empty column marker."""
    return value is not None and value != "" and not re.fullmatch(PLACEHOLDER, value)


def table_values(line: str, start: int, positions: list[int]) -> list[str]:
    """Use heading positions for sparse rows, allowing for shifted full rows."""
    tokens = list(
        re.compile(r"(?i:not set)|\S+(?:\s+\([^)]+\))?").finditer(line, start)
    )
    if len(tokens) == len(positions):
        return [token[0] for token in tokens]
    values = [""] * len(positions)
    for token in tokens:
        index = min(
            range(len(positions)), key=lambda i: abs(positions[i] - token.start())
        )
        if values[index]:
            raise ValueError(f"Invalid OSPF columns: {line}")
        values[index] = token[0]
    return values


def join_wrapped(
    rows: list[str], before: re.Pattern[str], after: re.Pattern[str]
) -> Iterator[str]:
    """Rejoin a wrapped name only when both sides match the table structure."""
    lines = iter(rows)
    for line in lines:
        if before.fullmatch(line):
            tail = next(lines, "")
            if not after.match(tail):
                raise ValueError(f"Invalid wrapped OSPF row: {line} {tail}")
            line += " " + tail
        yield line


def block_areas(
    lines: list[str], kind: str, columns: str
) -> Iterator[tuple[str, str, list[str]]]:
    """Yield per-area router tables for global and local label blocks."""
    header = re.compile(rf"OSPF Segment Routing {kind} Blocks in Area (\S+)")
    seen: set[str] = set()
    for match, rows in sections(lines, header):
        area = match[1]
        if area in seen:
            raise ValueError(f"Duplicate OSPF area: {match[0]}")
        seen.add(area)
        data = table_rows(rows, columns)
        yield area, rows[0], data
