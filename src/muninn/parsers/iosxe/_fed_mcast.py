"""Shared IOS-XE FED multicast counters and hardware identifiers."""

import re
from collections.abc import Callable, Mapping
from typing import Annotated, TypedDict, TypeVar

from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    blocks,
    counter_value,
    is_placeholder,
    report_cells,
)
from muninn.parsers.iosxe._multicast import counter_pair
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME
from muninn.schema import SchemaDoc

Asic = Annotated[str, SchemaDoc("ASIC number.")]
_Hardware = TypeVar("_Hardware")
Mvrf = Annotated[str, SchemaDoc("Multicast VRF ID.")]
FSET = (
    r"Fset Urid\s*\(\s*[Hh]ash\s*\)\s*:\s*"
    rf"(?P<fset_urid>{CELL})\s*\(\s*(?P<fset_hash>{CELL})\s*\)"
)
COOKIE = r"\s*\(cookie:\s*urid:(?P<cookie_urid>[^)]+)\)"


class Counts(TypedDict, total=False):
    """Current count and maximum reached."""

    current_count: int
    max_reached: int


def summary_fields(
    lines: list[str], pairs: Mapping[str, str]
) -> tuple[dict, list[str]]:
    """Separate current/maximum pairs from the other summary fields."""
    fields: dict[str, Counts] = {}
    rest = []
    for line in lines:
        label, sep, value = line.partition(":")
        key = pairs.get(" ".join(label.replace("/", " / ").split()))
        if not key or not sep:
            rest.append(line)
            continue
        current, maximum = counter_pair(re.sub(r"\s*/\s*", "/", value.strip()), line)
        counts = Counts()
        if current is not None:
            counts["current_count"] = current
        if maximum is not None:
            counts["max_reached"] = maximum
        add(fields, key, counts, line)
    return {k: v for k, v in fields.items() if v}, rest


def asic_ids(fields: dict, key: str, match: re.Match[str]) -> None:
    """Collect an identifier per ASIC, preserving the printed representation."""
    if not is_placeholder(match[2]):
        add(fields.setdefault(key, {}), match[1], match[2], match[0])


def asic_sections(
    rows: list[str], heading: str, parse: Callable[[list[str]], _Hardware]
) -> tuple[list[str], dict[str, _Hardware]]:
    """Read each trailing ASIC section before checking the next heading."""
    pattern = rf"{heading}\[(\d+)\]\s*:"
    start = next(
        (i for i, row in enumerate(rows) if re.fullmatch(pattern, row)), len(rows)
    )
    hardware: dict[str, _Hardware] = {}
    for header, body in blocks(rows[start:], pattern):
        add(hardware, header[1], parse(body), header[0])
    return rows[:start], hardware


def unique_label(line: str, seen: set[str]) -> str:
    """Check for a repeated label even when the first value was a placeholder."""
    label = " ".join(line.partition(":")[0].split())
    if label in seen:
        raise ValueError(f"Duplicate multicast field: {line}")
    seen.add(label)
    return label


def read_attribute(
    fields: dict,
    line: str,
    labels: Mapping[str, str],
    numbers: set[str],
    seen: set[str],
) -> None:
    """Read one scalar between tables, reporting unexpected rows in input order."""
    key = labels.get(unique_label(line, seen))
    _, sep, raw = line.partition(":")
    if not sep or not key:
        raise ValueError(f"Unexpected multicast field: {line}")
    value = raw.strip()
    if is_placeholder(value):
        return
    if key in numbers:
        add(fields, key, counter_value(value, line), line)
    elif key in {"layer_3_stub_entry", "secondary_vlan", "pvlan"}:
        if value.casefold() not in {"yes", "no"}:
            raise ValueError(f"Expected yes or no: {line}")
        add(fields, key, value.casefold() == "yes", line)
    else:
        add(fields, key, value, line)


def _table_cells(line: str, names: list[str], starts: list[int]) -> list[str]:
    values = report_cells(line, starts)
    if all(
        name == "Flags" or " " not in value or is_placeholder(value)
        for name, value in zip(names, values, strict=True)
    ):
        return values
    # In compact rows the heading offsets run through populated columns.
    words = re.findall(CELL, line)
    extra = len(words) - len(names)
    if extra > 0 and "Flags" in names:
        i = names.index("Flags")
        words[i : i + extra + 1] = [" ".join(words[i : i + extra + 1])]
    if len(words) != len(names):
        raise ValueError(f"Invalid multicast columns: {line}")
    return words


def interface_cells(heading: str, line: str, lines: Lines) -> list[str]:
    """Keep blank cells in FED interface tables, including multiword flags."""
    columns = list(re.finditer(r"VP Interface|Physical interface|\S+", heading))
    starts = [column.start() for column in columns]
    names = [column[0] for column in columns]
    # A full interface name can touch the next interface or its dash placeholder.
    line = re.sub(rf"(\s{INTERFACE_NAME})(?={INTERFACE_NAME}\b|-{{3,}})", r"\1 ", line)
    width = len(line.split())
    if width in (1, 2) and len(line) >= starts[width] - 1:
        if tail := lines.take(rf"(?:{INTERFACE_NAME}|-+|N/A)(?:\s+.*)?"):
            line += " " + tail[0]
    values = _table_cells(line, names, starts)
    for i in (1, 2):
        if not values[i].strip("-") or is_placeholder(values[i]):
            values[i] = ""
        elif not re.fullmatch(INTERFACE_NAME, values[i]):
            raise ValueError(f"Invalid interface: {line}")
    return values
