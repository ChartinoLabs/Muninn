"""Read SmartAX port locations, tables and labeled blocks."""

import re
from collections.abc import Callable, Iterator, Mapping
from typing import Annotated, TypeVar

from muninn.os import OS
from muninn.parsers._fields import populated
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.schema import SchemaDoc
from muninn.utils import canonical_interface_name

Location = Annotated[str, SchemaDoc("Frame/slot/port without padding, e.g. 0/1/0.")]
OntId = Annotated[str, SchemaDoc("ONT ID on the PON port.")]
SlotId = Annotated[str, SchemaDoc("Board slot ID.")]
PortType = Annotated[str, SchemaDoc("ONT port type.")]
OntPortId = Annotated[str, SchemaDoc("ONT port ID.")]
MacAddress = Annotated[str, SchemaDoc("MAC address.")]
SsidIndex = Annotated[str, SchemaDoc("SSID index.")]
FSP = r"\d+\s*/\s*\d+\s*/\s*\d+"
MAC = r"[\da-fA-F]{4}(?:-[\da-fA-F]{4}){2}"
WAIT = "Command is being executed. Please wait"
BREAK = "During the course of print ,press CTRL_C to break"
_T = TypeVar("_T")
Converter = Callable[[str], object]


def port(value: str) -> str:
    """Validate and unpad a frame/slot/port location."""
    if not re.fullmatch(FSP, value):
        raise ValueError(f"Invalid F/S/P: {value}")
    return canonical_interface_name(value, os=OS.HUAWEI_SMARTAX)


def insert(data: dict[str, _T], key: str, value: _T, line: str) -> None:
    """Reject duplicate and missing identifiers."""
    if key in data or not present(key):
        raise ValueError(f"Duplicate or missing {key!r}: {line}")
    data[key] = value


def present(value: str) -> bool:
    """Some SmartAX columns use a full width of dashes."""
    return populated(value) and bool(value.strip("-")) and value != "ONT_NO_DESCRIPTION"


def yes_no(value: str) -> bool:
    """Read a yes/no flag, rejecting unexpected states."""
    if value.lower() not in ("yes", "no"):
        raise ValueError(f"Invalid yes/no flag: {value}")
    return value.lower() == "yes"


def number(value: str, line: str) -> int:
    """Read an unsigned counter or ID, retaining the row on error."""
    if not value.isdecimal():
        raise ValueError(f"Expected a number: {line}")
    return int(value)


def counts(row: str, **values: str | None) -> dict[str, int]:
    """Read the populated counters in a summary line."""
    return {
        key: number(value, row)
        for key, value in values.items()
        if value and present(value)
    }


def number_or_word(value: str) -> int | str:
    """Keep modes such as adaptive in numeric columns."""
    return int(value) if value.isdecimal() else value


def lines(output: str, banner: str = "", *, aligned: bool = False) -> list[str]:
    """Strip terminal framing only at the edges, preserving table spacing on request."""
    rows = [line.rstrip() for line in output.splitlines() if line.strip()]
    prompt = r"[^\s#>]*[#>]"
    if rows and re.fullmatch(rf"{prompt}\s*display\s+.+", rows[0].strip(), re.I):
        rows.pop(0)
    if rows and re.fullmatch(prompt, rows[-1].strip()):
        rows.pop()
    rows = [
        line if aligned else line.lstrip()
        for line in rows
        if not SEPARATOR_DASH_SPACE_RE.fullmatch(line)
    ]
    if rows and rows[0].strip() == banner:
        rows.pop(0)
    if not rows:
        raise ValueError("Missing SmartAX output")
    return rows


def without_legend(rows: list[str], legend: str) -> list[str]:
    """Remove a known explanation, allowing line wrapping to vary."""
    for index, row in enumerate(rows):
        if re.match(r"Notes?\s*:", row.lstrip()):
            if not index or " ".join(" ".join(rows[index:]).split()) != legend:
                raise ValueError(f"Unexpected legend: {rows[index:]}")
            return rows[:index]
    return rows


def match(pattern: str, line: str) -> re.Match[str]:
    """Require the entire row to fit its layout."""
    found = re.fullmatch(pattern, line)
    if not found:
        raise ValueError(f"Unexpected row: {line}")
    return found


def table(rows: list[str], *headers: str) -> list[str]:
    """Check each heading, ignoring column padding, and require data."""
    for index, heading in enumerate(headers):
        if index >= len(rows) or " ".join(rows[index].split()) != heading:
            raise ValueError(f"Expected {heading!r}, got {rows[index : index + 1]}")
    if len(rows) <= len(headers):
        raise ValueError(f"Missing rows after {headers[-1]}")
    return rows[len(headers) :]


def blocks(rows: list[str], pattern: str) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Split repeated sections at a full-line heading."""
    start = 0
    header = match(pattern, rows[0] if rows else "")
    for index, row in enumerate(rows[1:], 1):
        if found := re.fullmatch(pattern, row):
            yield header, rows[start + 1 : index]
            header, start = found, index
    yield header, rows[start + 1 :]


def cells(row: str, starts: list[int]) -> list[str]:
    """Locate blank cells by column boundaries when splitting would shift values."""
    words = row.split()
    if len(words) == len(starts):
        return words
    values = [
        row[start:end].strip()
        for start, end in zip(starts, [*starts[1:], len(row)], strict=True)
    ]
    if words != [value for value in values if value]:
        raise ValueError(f"Invalid table row: {row}")
    return values


def columns(
    line: str, text: str | list[str], keys: tuple[str, ...], **converters: Converter
) -> dict[str, object]:
    """Read whitespace-separated columns, omitting placeholders."""
    values = text.split() if isinstance(text, str) else text
    if len(values) != len(keys):
        raise ValueError(f"Invalid column count: {line}")
    try:
        return {
            key: converters.get(key, str)(value)
            for key, value in zip(keys, values, strict=True)
            if present(value)
        }
    except ValueError as exc:
        raise ValueError(f"Invalid column: {line}") from exc


def fields(
    rows: list[str], labels: Mapping[str, str], **converters: Converter
) -> dict[str, object]:
    """Read colon-separated labels with optional padding and typed values."""
    data: dict[str, object] = {}
    seen: set[str] = set()
    for row in rows:
        label, sep, raw = row.partition(":")
        key = labels.get(label.strip())
        if not sep or not key or key in seen:
            raise ValueError(f"Unexpected or duplicate field: {row}")
        seen.add(key)
        value = raw.strip()
        if present(value):
            try:
                data[key] = converters.get(key, str)(value)
            except ValueError as exc:
                raise ValueError(f"Invalid value: {row}") from exc
    return data


def ont_header(rows: list[str]) -> tuple[str, str]:
    """Read a two-line ONT identifier."""
    if len(rows) < 2:
        raise ValueError(f"Incomplete ONT header: {rows}")
    return port(match(rf"F/S/P\s*:\s*({FSP})", rows[0])[1]), match(
        r"ONT[ -]ID\s*:\s*(\d+)", rows[1]
    )[1]
