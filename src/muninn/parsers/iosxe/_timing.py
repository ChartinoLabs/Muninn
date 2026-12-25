"""Shared readers for IOS-XE timing and Ethernet status reports."""

import re
from collections.abc import Callable, Iterable, Iterator
from typing import TypeVar

from muninn.os import OS
from muninn.utils import canonical_interface_name

from ._command_output import command_body
from ._evpn import cells

T = TypeVar("T")
Fields = dict[str, tuple[str, Callable[[str], object]]]


def interface(name: str) -> str:
    """Expand an IOS-XE interface name."""
    return canonical_interface_name(name, os=OS.CISCO_IOSXE)


def present(value: str) -> bool:
    """Exclude unreported settings, including the clock legend's NA."""
    return value.casefold() not in {
        "",
        "-",
        "--",
        "---",
        "na",
        "n/a",
        "none",
        "not set",
        "unknown",
    }


def counts(value: str) -> tuple[int | None, int | None]:
    """Read paired counters without splitting the slash in N/A."""
    if not present(value):
        return None, None
    match = re.fullmatch(r"(N/A|[^/]+)/(N/A|[^/]+)", value, re.I)
    if not match:
        raise ValueError(value)
    left, right = (part.strip() for part in match.groups())
    return int(left) if present(left) else None, int(right) if present(right) else None


def flag(value: str) -> bool:
    """Read an explicit true/false or yes/no value."""
    return {"true": True, "yes": True, "false": False, "no": False}[value.casefold()]


def quantity(unit: str) -> Callable[[str], int | None]:
    """Read an integer followed by the printed unit."""

    def parse(value: str) -> int | None:
        number, _, suffix = value.rpartition(" ")
        number = number.strip()
        if suffix != unit or not number:
            raise ValueError(value)
        return int(number) if present(number) else None

    return parse


def add(entries: dict[str, T], key: str, value: T, line: str) -> None:
    """Store a field or row without overwriting another."""
    if key in entries:
        raise ValueError(f"Duplicate entry: {line}")
    entries[key] = value


def lines(output: str, command: str, *, aligned: bool = False) -> list[str]:
    """Remove the surrounding CLI session and keep indentation for tables."""
    body = command_body(output, command)
    return [
        line.rstrip() if aligned else line.strip()
        for line in body.splitlines()
        if line.strip()
    ]


def _row_cells(line: str, starts: list[int], second_id: str | None) -> list[str]:
    """Distinguish a name touching the next value from one pushing it right."""
    first = re.match(r"\s*(\S+)\s+(\S+)", line)
    boundary = starts[1]
    if not first or first.end(1) < boundary:
        return cells(line, starts)
    if second_id:
        shifted = re.fullmatch(second_id, first[2]) is not None
    else:
        # The clock signal column can be blank. The interface ends in a digit.
        shifted = len(line.split()) == len(starts)
        if not shifted and first[1][-1].isdigit():
            return cells(line, starts)
    if shifted:
        offset = first.start(2) - boundary
        return cells(line, [0, *(pos + offset for pos in starts[1:])])
    return [
        line[:boundary].strip(),
        *cells(line[boundary:], [pos - boundary for pos in starts[1:]]),
    ]


def table(
    rows: list[str], headings: tuple[str, ...], *, second_id: str | None = None
) -> Iterator[tuple[str, list[str]]]:
    """Keep blank columns and join long names wrapped before the second column."""
    starts: list[int] = []
    pending = ""
    for line in rows:
        if " ".join(line.split()) == " ".join(label.strip() for label in headings):
            starts = [0, *(line.index(label) for label in headings[1:])]
            continue
        if re.fullmatch(r"[- ]{3,}", line):
            continue
        if not starts:
            raise ValueError(f"Missing {headings[0]} header before: {line}")
        if pending:
            if len(line) - len(line.lstrip()) < starts[1]:
                raise ValueError(f"Invalid wrapped row: {pending}")
            yield pending + " " + line, [pending, *cells(line, starts)[1:]]
            pending = ""
        elif len(line) >= starts[1] - 1 and len(line.split()) == 1:
            pending = line.strip()
        else:
            yield line, _row_cells(line, starts, second_id)
    if pending:
        raise ValueError(f"Incomplete row: {pending}")


def blocks(
    rows: Iterable[str], pattern: str
) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Group lines under each matching header and reject orphan rows."""
    header = None
    body: list[str] = []
    for line in rows:
        if match := re.fullmatch(pattern, line):
            if header:
                yield header, body
            header, body = match, []
        elif header:
            body.append(line)
        else:
            raise ValueError(f"Unexpected row: {line}")
    if header:
        yield header, body


def read_field(entry: dict[str, object], fields: Fields, line: str) -> None:
    """Read a known label and preserve any colons in its value."""
    label, sep, raw = line.partition(":")
    if not sep or label.strip() not in fields:
        raise ValueError(f"Unexpected field: {line}")
    key, convert = fields[label.strip()]
    value = raw.strip()
    if present(value):
        try:
            parsed = convert(value)
        except (ValueError, KeyError) as exc:
            raise ValueError(f"Invalid field: {line}") from exc
        if parsed is not None:
            add(entry, key, parsed, line)
