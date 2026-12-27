"""Common IOS-XE FED QoS headings and table cells."""

import re
from typing import Annotated, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parsers.iosxe._fields import (
    cli_lines,
    counter_value,
    is_placeholder,
    labeled_fields,
    sparse_row,
)
from muninn.parsers.iosxe._security import Lines
from muninn.schema import SchemaDoc
from muninn.utils import canonical_interface_name

QueueId = Annotated[str, SchemaDoc("Queue ID.")]
AsicId = Annotated[str, SchemaDoc("ASIC number.")]
HEX = r"0x[\da-fA-F]+"
YES_NO = ("Yes", "No")
Y_N = ("Y", "N")
TRUE_FALSE = ("True", "False")


def _flag(value: str, spellings: tuple[str, str], line: str) -> bool:
    """Accept only the pair printed for this field."""
    if value not in spellings:
        raise ValueError(f"Invalid flag: {line}")
    return value == spellings[0]


def true_false(lines: Lines, label: str) -> bool | None:
    """Read an optional True/False line, omitting unavailable values."""
    row = lines.next_line
    if value := lines.value(rf"{re.escape(label)}: ?(.*)"):
        return _flag(value, TRUE_FALSE, row)
    return None


def _aligned(row: str, gaps: tuple[int, ...]) -> str:
    """Keep multiword queue names and policer lists in their printed columns."""
    if any(row[i : i + 1].strip() for i in gaps):
        return row
    cells = [
        row[start:end].strip()
        for start, end in zip((0, *gaps), (*gaps, len(row)), strict=True)
    ]
    if not any(cells[1:]):
        return row
    # Port shaping shares the queue columns but has no queue number.
    if not cells[0]:
        cells.pop(0)
    return " ".join(cell or "-" for cell in cells)


def report(output: str, *, columns: dict[str, tuple[int, ...]] | None = None) -> Lines:
    """Preserve blank numeric cells using the gaps in the column ruler."""
    rows: list[str] = []
    gaps: tuple[int, ...] = ()
    header = ""
    for row in cli_lines(output, aligned=True):
        if re.fullmatch(r"(?=.*[-=*+]{3})[-=+*| ]+", row):
            gaps = tuple(m.end() for m in re.finditer("[-=]+", row))[:-1]
            continue
        if not re.match(r" *\d+ ", row):
            gaps = ()
            header = " ".join(row.split())
        elif columns and header in columns:
            row = _aligned(row, columns[header])
        elif gaps:
            # A short last label row contains only the first of three groups.
            if len(gaps) == 11 and len(row) <= gaps[3]:
                gaps = gaps[:3]
            row = sparse_row(row, gaps)
        rows.append(" ".join(row.split()))
    return Lines.from_rows(rows)


def interface(name: str) -> str:
    """Expand abbreviated IOS-XE interface names."""
    return canonical_interface_name(name, os=OS.CISCO_IOSXE)


def numbers(line: str, fields: str, cells: list[str]) -> dict[str, int]:
    """Check column counts and parse decimal counters independently."""
    keys = fields.split()
    if len(keys) != len(cells):
        raise ValueError(f"Wrong number of counters: {line}")
    return {
        k: v
        for k, cell in zip(keys, cells, strict=True)
        if (v := counter_value(cell, line)) is not None
    }


def values(
    line: str,
    fields: str,
    cells: list[str],
    *,
    strings: str = "",
    flags: dict[str, tuple[str, str]] | None = None,
) -> dict[str, int | str | bool]:
    """Read a mix of identifiers, states and numbers, omitting missing cells."""
    keys = fields.split()
    if len(keys) != len(cells):
        raise ValueError(f"Wrong number of fields: {line}")
    result: dict[str, int | str | bool] = {}
    for key, cell in zip(keys, cells, strict=True):
        if is_placeholder(cell):
            continue
        if flags and key in flags:
            result[key] = _flag(cell, flags[key], line)
        elif key in strings.split():
            result[key] = cell
        elif (v := counter_value(cell, line)) is not None:
            result[key] = v
    return result


class Traffic(TypedDict, total=False):
    """Packet and byte counts."""

    packets: int
    bytes: int


def traffic(lines: Lines, label: str) -> Traffic:
    """Read one row of a pipe-delimited queue counter table."""
    row = lines.expect(rf"\| {label} \|([^|]*)\|([^|]*)\|")
    return cast(
        Traffic, numbers(row[0], "packets bytes", [row[1].strip(), row[2].strip()])
    )


class Policy(TypedDict):
    """Interface policy and class group information."""

    interface: str
    policy_name: str
    direction: str
    cgid: str
    classes: NotRequired[int]
    tcg_ref_count: NotRequired[int]
    filter_state: NotRequired[str]
    vmr_state: NotRequired[str]


def fields(
    lines: Lines,
    labels: dict[str, str],
    integers: str = "",
    *,
    flags: dict[str, tuple[str, str]] | None = None,
) -> dict[str, object]:
    """Read consecutive labeled fields up to the next section."""
    rows = []
    while lines.rows and lines.next_line.partition(":")[0].strip() in labels:
        rows.append(lines.rows.popleft())
    result = labeled_fields(rows, labels, set(integers.split()))
    if flags:
        for row in rows:
            label, _, value = row.partition(":")
            key = labels[label.strip()]
            if key in flags and key in result:
                result[key] = _flag(value.strip(), flags[key], row)
    return result


def policy(lines: Lines) -> Policy:
    """Read the interface heading and verify the repeated class group ID."""
    row = lines.expect(rf"\[([^,]+), ([^,]+), (\S+)\]: CGID = ({HEX})")
    lines.expect(f"cgid: {row[4]}")
    counts = fields(
        lines,
        {
            "No of classes": "classes",
            "TCG ref count": "tcg_ref_count",
            "Filter state": "filter_state",
            "VMR state": "vmr_state",
        },
        "classes tcg_ref_count",
    )
    return {
        "interface": interface(row[1]),
        "policy_name": row[2],
        "direction": row[3],
        "cgid": row[4],
        **counts,
    }
