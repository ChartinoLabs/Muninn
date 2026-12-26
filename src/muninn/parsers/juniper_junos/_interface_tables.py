"""Common Junos interface headings, table keys, and LACP counters."""

import re
from collections.abc import Iterator
from typing import Annotated, NotRequired, TypedDict, TypeVar, cast

from muninn.os import OS
from muninn.parsers._fields import populated
from muninn.schema import SchemaDoc
from muninn.utils import canonical_interface_name

QueueNumber = Annotated[str, SchemaDoc("Interface queue number.")]
_T = TypeVar("_T")


def interface_name(value: str) -> str:
    """Keep Junos interface names in their native form."""
    return canonical_interface_name(value, os=OS.JUNIPER_JUNOS)


def lines_for(output: str, command: str) -> list[str]:
    """Strip Junos prompts and the initial command echo, keeping column offsets."""
    lines = [line.rstrip() for line in output.splitlines() if line.strip()]
    prompt = re.compile(r"\{(?:master|primary)(?::\w+)?\}")
    if lines and prompt.fullmatch(lines[0].strip()):
        lines.pop(0)
    if lines and re.fullmatch(rf"(?:\S*\s*[>#]\s*)?{command}", lines[0].strip()):
        lines.pop(0)
    if lines and re.fullmatch(r"[^\s>#]*\s*[>#]", lines[-1].strip()):
        lines.pop()
    if lines and prompt.fullmatch(lines[-1].strip()):
        lines.pop()
    return lines


def interface_rows(lines: list[str]) -> Iterator[str]:
    """Join a wrapped first column only to a more deeply indented row."""
    if not lines:
        return
    pending = ""
    indent = len(lines[0]) - len(lines[0].lstrip())
    for line in lines:
        column = len(line) - len(line.lstrip())
        if pending:
            if column <= indent:
                raise ValueError(f"Missing interface columns: {pending}")
            line = (pending + " ").ljust(column) + line.lstrip()
            pending = ""
        elif column == indent and re.fullmatch(r"\s*[A-Za-z][\w./:-]*\d", line):
            pending = line
            continue
        yield line
    if pending:
        raise ValueError(f"Missing interface columns: {pending}")


def table_rows(output: str, command: str, heading: str) -> tuple[str, list[str]]:
    """Require a column heading and at least one data row."""
    lines = lines_for(output, command)
    if len(lines) < 2 or " ".join(lines[0].split()) != heading:
        raise ValueError(f"Expected table with heading {heading!r}")
    return lines[0], list(interface_rows(lines[1:]))


def insert(entries: dict[str, _T], key: str, value: _T, line: str) -> None:
    """Reject duplicate identifiers before inserting a row."""
    if key in entries:
        raise ValueError(f"Duplicate {key}: {line}")
    entries[key] = value


def blocks(lines: list[str], prefix: str) -> Iterator[list[str]]:
    """Split at repeated headings, keeping any leading fields in their own block."""
    block: list[str] = []
    for raw in lines:
        line = raw.strip()
        if block and line.startswith(prefix):
            yield block
            block = []
        block.append(line)
    if block:
        yield block


class InterfaceStatus(TypedDict):
    """Administrative and physical link states."""

    admin_status: NotRequired[str]
    link_status: NotRequired[str]


def status(admin: str, link: str) -> InterfaceStatus:
    """Read status columns without inferring one state from the other."""
    entry = InterfaceStatus()
    if populated(admin):
        entry["admin_status"] = admin
    if populated(link):
        entry["link_status"] = link
    return entry


def status_columns(line: str, heading: str) -> list[str]:
    """Read a summary row, allowing unnumbered names in the aligned table."""
    parts = line.split(maxsplit=3)
    if (
        heading
        and len(parts) > 1
        and line[len(parts[0]) : heading.index("Admin")].isspace()
    ):
        admin, link, tail = [m.start() for m in re.finditer(r"\S+", heading)][1:4]
        # Use fixed boundaries only for aligned rows with an empty state.
        if not line[admin:link].strip() or not line[link:tail].strip():
            parts = [parts[0], line[admin:link].strip(), line[link:tail].strip()]
            if line[tail:].strip():
                parts.append(line[tail:].strip())
    if len(parts) < 3 or not re.fullmatch(r"[a-zA-Z][\w./:-]*", parts[0]):
        raise ValueError(f"Invalid interface row: {line}")
    if not re.search(r"\d", parts[0]) and (
        not heading or not line[len(parts[0]) : heading.index("Admin")].isspace()
    ):
        raise ValueError(f"Missing interface columns: {line}")
    return parts


def physical_header(line: str) -> tuple[str, InterfaceStatus]:
    """Read a physical interface heading with administrative and link states."""
    match = re.fullmatch(
        r"Physical interface:\s+(\S+),\s+([^,]+),\s+Physical link is (.+)", line
    )
    if not match:
        raise ValueError(f"Invalid physical interface: {line}")
    return interface_name(match[1]), status(match[2], match[3])


class LacpStatistics(TypedDict):
    """LACP frame counters for a member link."""

    lacp_rx: NotRequired[int]
    lacp_tx: NotRequired[int]
    unknown_rx: NotRequired[int]
    illegal_rx: NotRequired[int]


LACP_HEADING = "LACP Statistics: LACP Rx LACP Tx Unknown Rx Illegal Rx"


def number(value: str, line: str) -> int:
    """Read a numeric value with the full offending row in errors."""
    if not value.isdecimal():
        raise ValueError(f"Invalid counter: {line}")
    return int(value)


def counters(line: str, values: list[str], fields: tuple[str, ...]) -> dict[str, int]:
    """Read a fixed number of counter columns, allowing missing values."""
    if len(values) != len(fields):
        raise ValueError(f"Wrong counter column count: {line}")
    return {
        key: number(value, line)
        for key, value in zip(fields, values, strict=True)
        if populated(value)
    }


def counter_columns(
    line: str, heading: str, labels: tuple[str, ...], *, label: str = ""
) -> list[str]:
    """Place sparse, right-aligned counts by the end of each heading."""
    start = len(label or line.split()[0])
    ends = [heading.index(title) + len(title) for title in labels]
    return aligned_columns(line, start, ends)


def aligned_columns(line: str, start: int, ends: list[int]) -> list[str]:
    """Use whole tokens for full rows and column positions for sparse ones."""
    tokens = list(re.compile(r"\S+").finditer(line, start))
    if len(tokens) == len(ends):
        return [m[0] for m in tokens]
    values = [""] * len(ends)
    for token in tokens:
        index = min(range(len(ends)), key=lambda i: abs(ends[i] - token.end()))
        # Rows are indented a few spaces further than the heading.
        if values[index] or abs(ends[index] - token.end()) > 4:
            raise ValueError(f"Misaligned counter: {line}")
        values[index] = token[0]
    if not tokens:
        raise ValueError(f"Missing counters: {line}")
    return values


def lacp_row(line: str, heading: str) -> tuple[str, LacpStatistics]:
    """Read the same member counters in LACP and extensive interface output."""
    name = line.split()[0]
    values = counter_columns(
        line, heading, ("LACP Rx", "LACP Tx", "Unknown Rx", "Illegal Rx")
    )
    row = counters(line, values, ("lacp_rx", "lacp_tx", "unknown_rx", "illegal_rx"))
    return interface_name(name), cast(LacpStatistics, row)
