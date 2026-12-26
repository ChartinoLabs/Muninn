"""Configuration blocks and labeled rows shared by IOS-XE NAT FP reports."""

import re
from collections.abc import Iterator
from typing import Annotated, TypedDict

from muninn.schema import SchemaDoc

from ._fields import blocks, cli_lines, counter_value, is_placeholder

MappingId = Annotated[str, SchemaDoc("NAT mapping ID.")]


class MappingFields(TypedDict, total=False):
    """Fields common to static and dynamic mappings."""

    domain: str
    lookup: str
    flags: list[str]
    pool_id: int
    route_map_name: str
    last_stats_update: str
    last_refcount_value: int


STATS = (
    re.compile(r"Last stats update:\s*(?P<last_stats_update>.*)"),
    re.compile(r"Last refcount value:\s*(?P<last_refcount_value>.*)"),
)
MAPPING = (
    *STATS,
    re.compile(r"Flags:\s*(?P<flags>.*)"),
    re.compile(r"Route-map name:\s*(?P<route_map_name>.*)"),
)


def config_blocks(
    output: str, section: str, pattern: str
) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Find each configuration record following the dump heading."""
    lines = cli_lines(output)
    if len(lines) < 2 or lines[0] != f"Dump NAT {section} config":
        raise ValueError(f"Expected NAT {section} configuration")
    yield from blocks(lines[1:], pattern)


def _value(key: str, value: str, line: str, numbers: set[str]) -> object:
    if key in numbers or key == "last_refcount_value":
        return counter_value(value, line)
    if is_placeholder(value):
        return None
    if key == "flags":
        return [
            flag.strip()
            for flag in value.split(",")
            if not is_placeholder(flag.strip())
        ]
    return value


def _config_rows(
    header: re.Match[str], lines: list[str], patterns: tuple[re.Pattern[str], ...]
) -> Iterator[re.Match[str]]:
    # Pool and interface headings carry settings in addition to the identifier.
    yield header
    for line in lines:
        for pattern in patterns:
            if match := pattern.fullmatch(line):
                yield match
                break
        else:
            raise ValueError(f"Invalid NAT configuration row: {line}")


def config_fields(
    header: re.Match[str],
    lines: list[str],
    patterns: tuple[re.Pattern[str], ...],
    numbers: set[str],
) -> dict[str, object]:
    """Parse whole rows, including multi-field lines and comma-separated flags."""
    fields: dict[str, object] = {}
    seen: set[str] = set()
    for match in _config_rows(header, lines, patterns):
        for key, raw in match.groupdict().items():
            if key in seen:
                raise ValueError(f"Repeated NAT field: {match[0]}")
            seen.add(key)
            value = _value(key, raw.strip(), match[0], numbers)
            if value is not None:
                fields[key] = value
    return fields
