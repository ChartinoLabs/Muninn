"""Common IOS-XE IS-IS and CLNS output structures."""

import re
from collections.abc import Iterable, Iterator, Mapping
from typing import Annotated, TypedDict, cast

from muninn.parsers.iosxe._evpn import cells, interface as interface
from muninn.parsers.iosxe._ospf import NUMBER as NUMBER, reported as reported
from muninn.schema import SchemaDoc

Level = Annotated[str, SchemaDoc("IS-IS level as printed in the heading.")]
SystemId = Annotated[str, SchemaDoc("IS-IS system ID or hostname.")]
Algorithm = Annotated[str, SchemaDoc("IS-IS algorithm identifier.")]
TAG = re.compile(r"Tag\s+(\S+):")
FLEX = re.compile(
    r"Flex algorithm:\s*(\d+) Metric-Type:\s*(\S+) Alg-type:\s*(\S+) Priority:\s*(\d+)"
)
PREFIX_ATTR = r"X:(\d+) R:(\d+) N:(\d+)"
SID_FLAGS = r"R:(\d+) N:(\d+) P:(\d+) E:(\d+) V:(\d+) L:(\d+)"


class PrefixAttributes(TypedDict):
    """Flags advertised for a prefix."""

    x_flag: int
    r_flag: int
    n_flag: int


class Sid(TypedDict):
    """Prefix SID index and flags."""

    index: int
    r_flag: int
    n_flag: int
    p_flag: int
    e_flag: int
    v_flag: int
    l_flag: int


def prefix_attributes(x: str, r: str, n: str) -> PrefixAttributes:
    """Read the three prefix flags."""
    return {"x_flag": int(x), "r_flag": int(r), "n_flag": int(n)}


def sid(index: str, r: str, n: str, p: str, e: str, v: str, l_flag: str) -> Sid:
    """Read a SID and the flags following it."""
    return {
        "index": int(index),
        "r_flag": int(r),
        "n_flag": int(n),
        "p_flag": int(p),
        "e_flag": int(e),
        "v_flag": int(v),
        "l_flag": int(l_flag),
    }


def lines(output: str) -> list[str]:
    """Remove command echoes and prompts only at the capture boundaries."""
    output = re.sub(r"\\[ \t]*\r?\n[ \t]*", " ", output)
    rows = [line.strip() for line in output.splitlines() if line.strip()]
    if rows and rows[0].startswith("# Copyright "):
        rows.pop(0)
        if rows and rows[0] == "# All rights reserved":
            rows.pop(0)
    if rows and re.fullmatch(r"(?i)(?:\S*[#>]\s*)?sh(?:ow)? (?:isis|clns) .+", rows[0]):
        rows.pop(0)
    if rows and re.fullmatch(r"\S*[#>]", rows[-1]):
        rows.pop()
    return rows


def table_rows(
    rows: list[str], pattern: re.Pattern[str], columns: list[int], wrap_at: int = 1
) -> Iterator[str]:
    """Recover blank cells and wrapped names using the column header offsets.

    Full rows can overflow their columns. Only try fixed widths if the normal
    row pattern fails, and keep detail lines intact for the caller.
    """
    pending = iter(enumerate(rows))
    for index, row in pending:
        if pattern.fullmatch(row):
            yield row
            continue
        if (
            index + 1 < len(rows)
            and len(row) >= columns[wrap_at]
            and len(row.split()) == wrap_at
        ):
            joined = f"{row} {rows[index + 1]}"
            extra = len(row) + 1 - columns[wrap_at]
            offsets = columns[:wrap_at] + [start + extra for start in columns[wrap_at:]]
            if not pattern.fullmatch(joined):
                joined = aligned_row(joined, pattern, offsets)
            if pattern.fullmatch(joined):
                next(pending)
                yield joined
                continue
        yield aligned_row(row, pattern, columns)


def aligned_row(row: str, pattern: re.Pattern[str], columns: list[int]) -> str:
    """Only restore blank cells if the result is a valid table row."""
    # Values that fill the column exactly can touch the following cell.
    fixed = [
        row[start:end].strip() or "-"
        for start, end in zip(columns, [*columns[1:], None], strict=True)
    ]
    aligned = " ".join(fixed)
    if pattern.fullmatch(aligned):
        return aligned
    shifted = " ".join(value or "-" for value in cells(row, columns))
    return shifted if pattern.fullmatch(shifted) else row


def sections(
    rows: Iterable[str], header: re.Pattern[str]
) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Group rows by heading, rejecting data before the first heading."""
    current = None
    block: list[str] = []
    for row in rows:
        if match := header.fullmatch(row):
            if current:
                yield current, block
            current, block = match, []
        elif current:
            block.append(row)
        else:
            raise ValueError(f"Missing heading before {row}")
    if not current:
        raise ValueError("Missing IS-IS or CLNS heading")
    yield current, block


def check_key(entries: Mapping[str, object], key: str, row: str) -> None:
    """Reject a repeated identifier or scalar field."""
    if key in entries:
        raise ValueError(f"Duplicate {key} in {row}")


def number(value: str | None) -> int | None:
    """Read a decimal column matched by NUMBER, omitting placeholders."""
    return int(value) if value and value.isdecimal() else None


def fields(entry: Mapping[str, object], row: str, **values: object) -> None:
    """Add optional fields without overwriting an earlier line."""
    for key, value in values.items():
        if value is None or (isinstance(value, str) and not reported(value)):
            continue
        check_key(entry, key, row)
        cast(dict[str, object], entry)[key] = value


def read_fields(
    entry: Mapping[str, object],
    row: str,
    patterns: tuple[tuple[str, str], ...],
    *,
    strings: tuple[str, ...] = (),
) -> bool:
    """Read space-separated field names from the corresponding capture groups.

    A decimal capture also accepts CLI placeholders. Keep IDs as strings.
    """
    for pattern, names in patterns:
        if match := re.fullmatch(pattern.replace(r"(\d+)", rf"({NUMBER})"), row):
            values = {
                name: int(value)
                if value and value.isdecimal() and name not in strings
                else value
                for name, value in zip(names.split(), match.groups(), strict=True)
            }
            fields(entry, row, **values)
            return True
    return False
