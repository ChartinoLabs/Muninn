"""Shared NX-OS fabric table and labeled field parsing."""

import re
from collections.abc import Callable, Iterator, Mapping
from typing import TypeVar

from muninn.os import OS
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.utils import canonical_interface_name

_T = TypeVar("_T")
Field = tuple[str, Callable[[str], object]]


def interface(value: str) -> str:
    """Expand NX-OS interface abbreviations."""
    return canonical_interface_name(value, os=OS.CISCO_NXOS)


def reported(value: str) -> bool:
    """Test whether a column or field contains a value."""
    return value.lower() not in {"", "-", "--", "n/a", "none", "not set", "unknown"}


def boolean(value: str) -> bool:
    """Read explicit CLI boolean values."""
    if value.lower() in {"yes", "true"}:
        return True
    if value.lower() in {"no", "false"}:
        return False
    raise ValueError(f"Invalid boolean {value!r}")


def insert(entries: dict[str, _T], key: str, entry: _T, line: str) -> None:
    """Reject a repeated identifier without losing the original entry."""
    if key in entries:
        raise ValueError(f"Duplicate {key!r} in {line}")
    entries[key] = entry


def cli_lines(output: str) -> list[str]:
    """Remove command echoes and terminal prompts only at the reply boundaries."""
    lines = output.rstrip().splitlines()
    while lines and re.fullmatch(r"\S+#", lines[-1].strip()):
        lines.pop()
        while lines and not lines[-1].strip():
            lines.pop()
    start = 0
    while start < len(lines) and re.fullmatch(
        r"(?:\S+#\s*show\s+.+)?", lines[start].strip(), re.I
    ):
        start += 1
    return lines[start:]


def table(output: str, header: str) -> tuple[str, Iterator[str]]:
    """Return the aligned heading and its rows after any command legend."""
    lines = iter(cli_lines(output))
    for raw in lines:
        if " ".join(raw.split()) == header:
            return raw, (
                line.rstrip() for line in lines if not re.fullmatch(r"[-=\s]*", line)
            )
    raise ValueError(f"Missing table header {header!r}")


def table_rows(
    output: str, header: str, columns: tuple[str, ...] = ()
) -> Iterator[str]:
    """Preserve optional columns between the supplied heading offsets."""
    heading, lines = table(output, header)
    offsets = [heading.index(label) for label in columns]
    for line in lines:
        # Mark empty interior cells before splitting on whitespace. Some rows
        # start a character to the left of the heading (notably VNI groups).
        for start, end in zip(offsets, offsets[1:], strict=False):
            if len(line) > end and not line[start - 1 : end].strip():
                line = line[:start] + "-" + line[start + 1 :]
        yield line


def read_fields(lines: list[str], fields: Mapping[str, Field]) -> dict[str, object]:
    """Parse a block of labeled fields, retaining colons inside the values."""
    result: dict[str, object] = {}
    seen: set[str] = set()
    for line in lines:
        label, sep, value = line.partition(":")
        label, value = label.strip(), value.strip()
        if not sep or label not in fields or label in seen:
            raise ValueError(f"Unexpected field: {line}")
        seen.add(label)
        key, convert = fields[label]
        if reported(value):
            try:
                parsed = convert(value)
                if parsed is not None:
                    result[key] = parsed
            except ValueError as error:
                raise ValueError(f"Invalid field: {line}") from error
    return result


def blocks(output: str, start: str) -> Iterator[tuple[str, list[str]]]:
    """Group lines under each occurrence of a leading field."""
    header = ""
    lines: list[str] = []
    for raw in cli_lines(output):
        line = raw.strip()
        if not line or SEPARATOR_DASH_SPACE_RE.fullmatch(line):
            continue
        if line.startswith(start):
            if header:
                yield header, lines
            header, lines = line, []
        elif header:
            lines.append(line)
        else:
            raise ValueError(f"Unexpected line before {start} {line}")
    if not header:
        raise ValueError(f"Missing {start}")
    yield header, lines
