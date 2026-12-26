"""Shared Junos OSPF table and detail line handling."""

import re
from collections.abc import Collection, Iterable, Iterator, Mapping
from typing import Annotated, TypeVar, cast

from muninn.schema import SchemaDoc

InstanceName = Annotated[str, SchemaDoc("OSPF routing instance name.")]
TopologyName = Annotated[str, SchemaDoc("OSPF topology name.")]
LsaType = Annotated[str, SchemaDoc("Link state advertisement type.")]
_T = TypeVar("_T")

PLACEHOLDER = r"(?i:--?|n/a|none|unknown|not set)"
NUMBER = rf"(?:\d+|{PLACEHOLDER})"
_PROMPT = r"[\w.@:-]+[>#]"
_ECHO = re.compile(rf"(?:{_PROMPT}\s*)?show ospf3?\s+.+", re.IGNORECASE)


def lines(output: str) -> Iterator[str]:
    """Strip Junos prompts, blank lines, and the leading command echo."""
    first = True
    for raw in output.splitlines():
        line = raw.strip()
        if not line or re.fullmatch(r"\{(?:master|primary)(?::\S+)?\}", line):
            continue
        if re.fullmatch(_PROMPT, line):
            continue
        if first and _ECHO.fullmatch(line):
            first = False
            continue
        first = False
        yield line


def unwrapped(rows: Iterable[str], start: re.Pattern[str]) -> Iterator[str]:
    """Join a wrapped first column with its continuation, retaining bad rows."""
    iterator = iter(rows)
    for line in iterator:
        if start.fullmatch(line):
            line = f"{line} {next(iterator, '')}".rstrip()
        yield line


def insert(table: dict[str, _T], key: str, value: _T, line: str) -> _T:
    """Add one uniquely keyed row, reporting the source line on collision."""
    if key in table:
        raise ValueError(f"Duplicate OSPF entry {key!r}: {line}")
    table[key] = value
    return value


def read_fields(
    entry: Mapping[str, object],
    line: str,
    patterns: tuple[re.Pattern[str], ...],
    integers: Collection[str] = (),
) -> bool:
    """Read a whole detail line whose capture names are scalar schema fields."""
    for pattern in patterns:
        if match := pattern.fullmatch(line):
            apply_match(entry, match, integers)
            return True
    return False


def apply_match(
    entry: Mapping[str, object], match: re.Match[str], integers: Collection[str]
) -> None:
    """Convert only designated numeric fields, preserving IDs and text states."""
    for key, value in match.groupdict().items():
        if (
            value is None
            or re.fullmatch(PLACEHOLDER, value)
            and not (
                value.lower() == "none" and key in {"auth_type", "protection_type"}
            )
        ):
            continue
        field: object = value
        if key in {"passive", "ours"}:
            field = True
        elif key in integers and value.isdecimal():
            field = int(value)
        insert(cast(dict[str, object], entry), key, field, match.string)
