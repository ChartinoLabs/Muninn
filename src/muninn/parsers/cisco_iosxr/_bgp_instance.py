"""Common IOS-XR BGP instance, family, and labelled field readers."""

import re
from collections.abc import Iterator
from typing import cast

from ._cli_lines import Lines, check_new, placeholder

INSTANCE = r"show bgp instance (?P<instance>[^\s|]+) all all"
INSTANCE_DOC = "show bgp instance <instance> all all"


def instances(lines: Lines) -> Iterator[tuple[str, int]]:
    """Read instance headings, leaving each body for the caller."""
    seen: set[str] = set()
    while header := lines.take(r"BGP instance (\d+): '([^']+)'"):
        if header[2] in seen:
            raise ValueError(header[0])
        seen.add(header[2])
        lines.require(r"=+")
        yield header[2], int(header[1])
    if lines.line or not seen:
        raise ValueError(lines.line or "Missing BGP instance")


def families(lines: Lines) -> Iterator[str]:
    """Read the printed family names, including headings without tables."""
    seen: set[str] = set()
    while header := lines.take(r"Address Family: (.+)"):
        if header[1] in seen:
            raise ValueError(header[0])
        seen.add(header[1])
        lines.require(r"-+")
        yield header[1]
    if not seen:
        raise ValueError(lines.line or "Missing BGP address family")


def totals(lines: Lines, table: object) -> None:
    """Keep reported totals even for excerpts."""
    if fields(
        table,
        lines.line,
        (
            r"Processed (?P<n_total_prefixes>\S+) prefixes, "
            r"(?P<n_total_paths>\S+) paths",
        ),
    ):
        lines.require(r".+")


def fields(target: object, line: str, patterns: tuple[str, ...]) -> bool:
    """Store a complete labelled row. Only groups prefixed with n_ are numeric."""
    values = cast(dict[str, object], target)
    for pattern in patterns:
        if match := re.fullmatch(pattern, line):
            for name, value in match.groupdict().items():
                if value is None or placeholder(value):
                    continue
                key = name.removeprefix("n_")
                check_new(values, key, line)
                if name.startswith("n_") and not value.isdecimal():
                    raise ValueError(line)
                values[key] = int(value) if name.startswith("n_") else value
            return True
    return False
