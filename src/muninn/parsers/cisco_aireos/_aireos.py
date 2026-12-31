"""Read AireOS dot leaders, section headings, and table columns."""

import re
from collections.abc import Callable, Iterable, Mapping
from itertools import pairwise
from typing import Annotated, TypeVar

from muninn.os import OS
from muninn.parsers._fields import populated
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.schema import SchemaDoc
from muninn.utils import canonical_interface_name

ApName = Annotated[str, SchemaDoc("Access point name.")]
WlanId = Annotated[str, SchemaDoc("WLAN ID.")]
Port = Annotated[str, SchemaDoc("Controller port number or name.")]
ServerIndex = Annotated[str, SchemaDoc("Server index.")]
_T = TypeVar("_T")
Field = str | tuple[str, Callable[[str], object]]


def interface(name: str) -> str:
    """Preserve controller interface names."""
    return canonical_interface_name(name, os=OS.CISCO_AIREOS)


def present(value: str | None) -> bool:
    """Recognize empty cells and unconfigured settings."""
    return populated(value) and value.casefold() not in {
        "na",
        "<none>",
        "not configured",
        "unconfigured",
        "not applicable",
        "not available",
        "unspecified",
    }


def number_or_text(value: str) -> int | str:
    """Keep named values such as untagged and LAG."""
    return int(value) if value.isdecimal() else value


def quantity(unit: str) -> Callable[[str], int | None]:
    """Read an integer in the printed unit."""

    def convert(value: str) -> int | None:
        if not value.endswith(" " + unit):
            raise ValueError(value)
        amount = value.removesuffix(unit).strip()
        return int(amount) if present(amount) else None

    return convert


def yes_no(value: str) -> bool:
    """Read a Yes/No column."""
    if value.lower() not in {"yes", "no"}:
        raise ValueError(value)
    return value.lower() == "yes"


def true_false(value: str) -> bool:
    """Read a True/False column."""
    if value.lower() not in {"true", "false"}:
        raise ValueError(value)
    return value.lower() == "true"


def put(entries: dict[str, _T], key: str, value: _T, row: str) -> None:
    """Keep each identifier unique within its section."""
    if key in entries or not present(key):
        raise ValueError(f"Duplicate or missing identifier: {row}")
    entries[key] = value


def aligned(row: str, starts: list[int]) -> list[str] | None:
    """Read fixed columns only when the boundaries do not cut through values."""
    if any(row[i - 1 : i].strip() and row[i : i + 1].strip() for i in starts[1:]):
        return None
    parts = [row[a:b].strip() for a, b in pairwise([0, *starts[1:], len(row)])]
    if not parts[0] or sum(bool(part) for part in parts) < 3:
        return None
    return parts


def match(pattern: str, row: str, *, divider: str = "") -> re.Match[str]:
    """Require a complete row, reporting the offending text on failure."""
    if divider:
        starts = [part.start() for part in re.finditer("-+", divider)]
        if parts := aligned(row, starts):
            # Restore missing cells before applying the row grammar.
            text = "  ".join(part or "-" for part in parts)
            if padded := re.fullmatch(pattern, text):
                return padded
    found = re.fullmatch(pattern, row.strip())
    if not found:
        raise ValueError(f"Unexpected row: {row}")
    return found


def lines(output: str, *, keep_padding: bool = False) -> list[str]:
    """Strip terminal prompts at the boundaries and keep section indentation."""
    rows = [
        line if keep_padding else line.rstrip()
        for line in output.splitlines()
        if line.strip()
    ]
    prompt = r"(?:\([^()]+\)|[\w.-]*)\s*[>#]"
    if rows and re.fullmatch(prompt, rows[-1].strip()):
        rows.pop()
    if rows and (
        echo := re.fullmatch(rf"{prompt}\s*((?:show|ping)\s+.+)", rows[0].strip(), re.I)
    ):
        command = echo[1]
        rows.pop(0)
        # Ping reports include the echoed probe parameters.
        if command.lower().startswith("ping ") and rows and rows[0] != command:
            rows.insert(0, command)
    if not rows:
        raise ValueError("Missing controller output")
    return rows


def heading(row: str) -> str:
    """Normalize spacing in a heading or label."""
    return " ".join(row.split())


def table(
    rows: list[str], header: str, *, empty: bool = False, wrap_names: bool = False
) -> list[str]:
    """Validate the heading and underline before reading table rows."""
    if (
        len(rows) < 2
        or heading(rows[0]) != header
        or not SEPARATOR_DASH_SPACE_RE.fullmatch(rows[1])
    ):
        raise ValueError(f"Expected {header}: {rows[:2]}")
    if not empty and len(rows) == 2:
        raise ValueError(f"Missing data under {header}")
    if not wrap_names:
        return rows[2:]
    data: list[str] = []
    width = len(rows[1].split()[0])
    for row in rows[2:]:
        if (
            data
            and len(data[-1]) >= width
            and len(data[-1].split()) == 1
            and row[0].isspace()
        ):
            data[-1] += "  " + row.lstrip()
        else:
            data.append(row)
    return data


def split_at(rows: list[str], prefix: str) -> tuple[list[str], list[str]]:
    """Separate a preamble from a required section, keeping its heading."""
    for i, row in enumerate(rows):
        if heading(row).startswith(prefix):
            return rows[:i], rows[i:]
    context = [row for row in rows if ".." not in row][:2]
    raise ValueError(f"Missing {prefix}: {context or rows[:1]}")


def dotted(row: str) -> tuple[str, str]:
    """Split at the leader, preserving dots in labels, addresses, and versions."""
    parts = re.split(r"\.{2,}", row, maxsplit=1)
    if len(parts) != 2:
        raise ValueError(f"Missing dot leader: {row}")
    return heading(parts[0].rstrip(" :")), parts[1].strip()


def assign(result: dict, field: Field, value: str | None, row: str) -> None:
    """Convert a reported field, keeping the entire line in diagnostics."""
    if value is None or not present(value):
        return
    key, convert = (field, str) if isinstance(field, str) else field
    try:
        converted = convert(value)
    except ValueError as exc:
        raise ValueError(f"Invalid {key}: {row}") from exc
    if converted is not None:
        put(result, key, converted, row)


def cells(row: str, fields: Iterable[Field], values: Iterable[str | None]) -> dict:
    """Convert a table row using its column definitions."""
    result: dict = {}
    for field, value in zip(fields, values, strict=True):
        assign(result, field, value, row)
    return result


def settings(
    rows: Iterable[str], labels: Mapping[str, Field], *, separator: str | None = None
) -> dict:
    """Read one section of known labels and reject repeated or misplaced rows."""
    seen: set[str] = set()
    result: dict = {}
    for row in rows:
        if separator is None:
            label, value = dotted(row)
        else:
            name, sep, raw = row.partition(separator)
            if not sep:
                raise ValueError(f"Missing {separator}: {row}")
            label, value = heading(name), raw.strip()
        if label not in labels or label in seen:
            raise ValueError(f"Unexpected or repeated setting: {row}")
        seen.add(label)
        assign(result, labels[label], value, row)
    return result


def indented(rows: list[str]) -> tuple[list[str], list[str]]:
    """Take the indented lines immediately following a heading."""
    for i, row in enumerate(rows):
        if not row[0].isspace():
            return rows[:i], rows[i:]
    return rows, []


def sections(
    rows: Iterable[str], titles: set[str], *, nested: bool = False
) -> dict[str, list[str]]:
    """Group rows by title, keeping ungrouped fields under the empty key."""
    grouped: dict[str, list[str]] = {"": []}
    current = grouped[""]
    level = -1
    for row in rows:
        depth = len(row) - len(row.lstrip())
        if nested and depth <= level:
            current = grouped[""]
        title = heading(row)
        if title in titles:
            current = []
            level = depth
            put(grouped, title, current, row)
        else:
            current.append(row)
    return grouped


def subsections(rows: list[str], titles: set[str]) -> dict[str, list[str]]:
    """End a subsection when indentation returns to its heading level."""
    return sections(rows, titles, nested=True)
