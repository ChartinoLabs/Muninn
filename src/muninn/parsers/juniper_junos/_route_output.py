"""Common Junos routing output boundaries and routing table headers."""

import re
from collections.abc import Iterator
from typing import Annotated, TypedDict, TypeVar, cast

from muninn.parsers._fields import populated
from muninn.schema import SchemaDoc

TableName = Annotated[str, SchemaDoc("Routing table name.")]
Destination = Annotated[str, SchemaDoc("IP prefix or MPLS destination as printed.")]
RoutingInstance = Annotated[str, SchemaDoc("Routing instance name.")]

_T = TypeVar("_T")
_PROMPT = re.compile(r"\{(?:master|primary)(?::\S+)?\}|\S*[>#]")
_ECHO = re.compile(r"(?:\S*[>#]\s*)?show\s+.+", re.I)


def output_lines(output: str) -> list[str]:
    """Strip surrounding Junos prompts, a command echo, and empty lines."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    while lines and _PROMPT.fullmatch(lines[0]):
        lines.pop(0)
    if lines and _ECHO.fullmatch(lines[0]):
        lines.pop(0)
        while lines and _PROMPT.fullmatch(lines[0]):
            lines.pop(0)
    while lines and _PROMPT.fullmatch(lines[-1]):
        lines.pop()
    if not lines:
        raise ValueError("No Junos data found")
    return lines


def insert_unique(entries: dict[str, _T], key: str, value: _T, line: str) -> None:
    """Reject repeated identifiers within a section."""
    if key in entries:
        raise ValueError(f"Duplicate entry: {line}")
    entries[key] = value


def blocks(
    lines: list[str], header: re.Pattern[str]
) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Group lines by a full heading match, rejecting orphan rows."""
    current = None
    rows: list[str] = []
    for line in lines:
        if match := header.fullmatch(line):
            if current:
                yield current, rows
            current, rows = match, []
        elif current:
            rows.append(line)
        else:
            raise ValueError(f"Unexpected line before heading: {line}")
    if current:
        yield current, rows


# A missing numeric column must still consume its place in the row.
COUNT = r"(?:\d+|--?|(?i:n/a|none|unknown|not set))"


def counters(keys: tuple[str, ...], values: tuple[str, ...]) -> dict[str, int]:
    """Read positional counters matched by COUNT, omitting placeholders."""
    return {
        key: int(value)
        for key, value in zip(keys, values, strict=True)
        if populated(value)
    }


def unwrap(lines: list[str], first: str, rest: str) -> Iterator[str]:
    """Join a wrapped column only when the continuation has the expected form."""
    i = 0
    while i < len(lines):
        line = lines[i]
        if (
            i + 1 < len(lines)
            and re.fullmatch(first, line)
            and re.fullmatch(rest, lines[i + 1])
        ):
            i += 1
            line += " " + lines[i]
        yield line
        i += 1


class TableCounts(TypedDict, total=False):
    """Route counts printed in a RIB header."""

    destinations: int
    total_routes: int
    active_routes: int
    holddown: int
    hidden: int


TABLE = re.compile(
    rf"(\S+):\s+({COUNT}) destinations?,\s+({COUNT}) routes?\s+"
    rf"\(({COUNT}) active,\s+({COUNT}) holddown,\s+({COUNT}) hidden\)"
)
PREFIX = re.compile(
    r"(\*)?\s*(\S+/\d+|\d+(?:\(S=\d+\))?)\s+"
    rf"\(({COUNT}) entr(?:y|ies),\s+({COUNT}) announced\)"
)


def table_counts(match: re.Match[str]) -> TableCounts:
    """Extract the five counters without inferring counts from filtered rows."""
    keys = ("destinations", "total_routes", "active_routes", "holddown", "hidden")
    return cast(TableCounts, counters(keys, match.groups()[1:]))


class PathAttributes(TypedDict, total=False):
    """Attributes of a received or advertised BGP path."""

    next_hop: str
    flags: str
    med: int
    local_preference: int
    as_path: str
    communities: list[str]
    route_label: int
    entropy_label_capable: bool
    cluster_list: list[str]
    originator_id: str
    cluster_id: str


_ATTRIBUTES = {
    "Nexthop": "next_hop",
    "Flags": "flags",
    "MED": "med",
    "Localpref": "local_preference",
    "AS path": "as_path",
    "Communities": "communities",
    "Route Label": "route_label",
    "Cluster list": "cluster_list",
    "Originator ID": "originator_id",
    "Cluster ID": "cluster_id",
}


def path_attribute(line: str, values: dict[str, object]) -> bool:
    """Read one recognized path attribute and preserve explicit empty lists."""
    if line == "Entropy label capable":
        insert_unique(values, "entropy_label_capable", True, line)
        return True
    label, sep, text = line.partition(":")
    if not sep or label not in _ATTRIBUTES:
        return False
    key = _ATTRIBUTES[label]
    text = text.strip()
    if key in {"cluster_list", "communities"} and not text:
        insert_unique(values, key, [], line)
    elif populated(text):
        if key in {"med", "local_preference", "route_label"}:
            if not text.isdecimal():
                raise ValueError(f"Invalid path attribute: {line}")
            insert_unique(values, key, int(text), line)
        elif key in {"cluster_list", "communities"}:
            insert_unique(values, key, text.split(), line)
        else:
            insert_unique(values, key, text, line)
    return True
