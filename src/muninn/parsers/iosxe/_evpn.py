"""Shared readers for IOS-XE L2VPN EVPN output."""

import re
from bisect import bisect_right
from collections.abc import Callable, Iterator
from typing import Annotated, TypeVar

from muninn.os import OS
from muninn.patterns import INTERFACE_NAME_RE, SEPARATOR_DASH_SPACE_RE
from muninn.schema import SchemaDoc
from muninn.utils import canonical_interface_name

DomainId = Annotated[str, SchemaDoc("Bridge domain ID.")]
Esi = Annotated[str, SchemaDoc("Ethernet segment identifier.")]
RouteType = Annotated[str, SchemaDoc("Route type in the peer's route counters.")]
Fields = dict[str, tuple[str, Callable[[str], object]]]
T = TypeVar("T")


def present(value: str) -> bool:
    """Recognize unavailable values in EVPN reports."""
    return value.lower() not in {
        "",
        "-",
        "--",
        "n/a",
        "none",
        "not set",
        "not available",
        "unknown",
    }


def interface(name: str) -> str:
    """Expand an IOS-XE interface abbreviation."""
    return canonical_interface_name(name, os=OS.CISCO_IOSXE)


def quantity(unit: str) -> Callable[[str], int | None]:
    """Read a number with its printed unit, including a missing numeric value."""

    def parse(value: str) -> int | None:
        number = value.removesuffix(f" {unit}")
        return int(number) if present(number) else None

    return parse


def add(entries: dict[str, T], key: str, entry: T, line: str) -> None:
    """Reject repeated identifiers instead of overwriting earlier data."""
    if key in entries:
        raise ValueError(f"Duplicate EVPN entry: {line}")
    entries[key] = entry


def lines(output: str, *, aligned: bool = False) -> Iterator[str]:
    """Skip only surrounding CLI prompts, leading comments, and command echoes."""
    rows = output.rstrip().splitlines()
    if rows and re.fullmatch(r"[\w.-]+[>#]", rows[-1].strip()):
        rows.pop()
    started = False
    for raw in rows:
        line = raw.strip()
        if not line:
            continue
        if not started and (
            line.startswith("#")
            or re.match(r"(?:[\w.-]+[>#]\s*)?show\s+l2vpn\s+evpn\s+", line, re.I)
        ):
            continue
        started = True
        yield raw.rstrip() if aligned else line


def table_rows(rows: Iterator[str], wrap_at: int) -> Iterator[str]:
    """Rejoin rows that wrap after a long interface or IPv6 address."""
    pending = ""
    for line in rows:
        if "---" in line and SEPARATOR_DASH_SPACE_RE.fullmatch(line):
            continue
        if pending and len(line) - len(line.lstrip()) == wrap_at:
            yield pending + "\n" + line
            pending = ""
        else:
            if pending:
                yield pending
            pending = line
    if pending:
        yield pending


def cells(line: str, starts: list[int]) -> list[str]:
    """Use header offsets to preserve blank cells in sparse rows."""
    if "\n" in line:
        first, rest = line.split("\n")
        return cells(first, starts[:2]) + cells(rest, starts[2:])
    values = [""] * len(starts)
    offset = 0
    for token in re.finditer(r"\S+", line):
        column = bisect_right(starts, token.start() - offset) - 1
        if column < 0:
            raise ValueError(f"Invalid EVPN row: {line}")
        values[column] = (values[column] + " " + token[0]).strip()
        if column + 1 < len(starts):
            # A long port or IPv6 address pushes later columns to the right.
            offset = max(offset, token.end() + 1 - starts[column + 1])
    return values


def _continues(previous: str, line: str) -> bool:
    """Recognize only wrapped values belonging to the preceding detail line."""
    if previous.startswith(("Export-RTs:", "Import-RTs:")):
        return bool(re.fullmatch(r"[\d.]+:\d+(?:\s+[\d.]+:\d+)*", line))
    if previous.startswith("Interface:"):
        return all(INTERFACE_NAME_RE.fullmatch(name) for name in line.split())
    if line.startswith(("service instance ", "(Access VFI ", "(DF state: ")):
        return bool(
            INTERFACE_NAME_RE.fullmatch(previous.split()[0])
            or previous.startswith("Next Hop(s):")
            or re.match(r"\S+:\d+\s+", previous)
        )
    return False


def records(output: str, prefix: str) -> Iterator[tuple[str, list[str]]]:
    """Group labeled details by the first line of each entry."""
    header = ""
    body: list[str] = []
    for line in lines(output):
        if line.startswith(prefix):
            if header:
                yield header, body
            header, body = line, []
        elif body and _continues(body[-1], line):
            body[-1] += " " + line
        elif header:
            body.append(line)
        else:
            raise ValueError(f"Expected {prefix} in EVPN output: {line}")
    if not header:
        raise ValueError(f"Missing EVPN header: {prefix}")
    yield header, body


def read_field(entry: dict[str, object], fields: Fields, line: str) -> None:
    """Read a single labeled value, retaining colons inside addresses and timers."""
    label, sep, raw = line.partition(":")
    if not sep or label not in fields:
        raise ValueError(f"Unrecognized EVPN field: {line}")
    key, convert = fields[label]
    value = raw.strip()
    if present(value):
        try:
            parsed = convert(value)
        except ValueError as exc:
            raise ValueError(f"Invalid EVPN field: {line}") from exc
        if parsed is not None:
            add(entry, key, parsed, line)


def wrapped_rows(
    rows: Iterator[tuple[str, list[int]]], *columns: int
) -> Iterator[tuple[str, list[int]]]:
    """Join aligned continuations after a name or address fills its column."""
    pending = ""
    starts: list[int] = []
    for row, starts in rows:
        indent = len(row) - len(row.lstrip())
        if pending and indent in starts[1:]:
            column = starts.index(indent)
            if (
                column in columns
                and len(pending) >= indent - 1
                and len(pending.split()) == column
            ):
                pending += " " + row.lstrip()
                continue
        if pending:
            yield pending, starts
        pending = row
    if pending:
        yield pending, starts


def peer_fields(rows: list[str], fields: Fields) -> dict[str, object]:
    """Read peer attributes followed by optional per-type route counts."""
    entry: dict[str, object] = {}
    counts: dict[str, int] = {}
    counting = False
    for row in rows:
        if row == "Number of routes" and not counting:
            counting = True
        elif not counting:
            read_field(entry, fields, row)
        else:
            match = re.fullmatch(r"([^:]+?)\s*:\s*(.+)", row)
            if (
                not match
                or match[1] in fields
                or (present(match[2]) and not match[2].isdecimal())
            ):
                raise ValueError(f"Invalid route count: {row}")
            if present(match[2]):
                add(counts, match[1], int(match[2]), row)
    if counts:
        entry["num_routes"] = counts
    return entry


def identifier(entry: dict[str, object], key: str, rows: list[str]) -> str:
    """Remove a required identifier from a labeled record for use as a key."""
    value = entry.pop(key, None)
    if not isinstance(value, str) or len(value.split()) != 1:
        raise ValueError(f"Missing or invalid {key}: {rows}")
    return value
