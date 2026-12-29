"""Parse HP Comware 'display link-aggregation verbose' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_comware._aggregation import AGGREGATE, SYSTEM, aggregation_rows
from muninn.parsers.hp_comware._comware_fields import (
    blocks,
    cells,
    columns,
    insert,
    port,
)
from muninn.patterns import INTERFACE_NAME, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_comware.display_link_aggregation_verbose import (
        DisplayLinkAggregationVerboseResultWithNulls,
    )


class Member(TypedDict, total=False):
    """Columns for one local port or remote actor."""

    annotation: str
    status: str
    priority: int
    index: int
    partner: int
    oper_key: int
    system_priority: str
    system_id: str
    flag: str


class Aggregate(TypedDict, total=False):
    """Aggregate configuration and local and remote port tables."""

    creation_mode: str
    aggregation_mode: str
    loadsharing_type: str
    management_vlans: list[str]
    system_priority: str
    system_id: str
    local: dict[InterfaceName, Member]
    remote: dict[InterfaceName, Member]


class DisplayLinkAggregationVerboseResult(TypedDict):
    """Link aggregation groups by aggregate interface."""

    interfaces: dict[InterfaceName, Aggregate]


_HEADERS = {
    "Port Status Priority Index Oper-Key Flag": (
        "status",
        "priority",
        "index",
        "oper_key",
        "flag",
    ),
    "Port Status Priority Oper-Key Flag": ("status", "priority", "oper_key", "flag"),
    "Actor Priority Index Oper-Key SystemID Flag": (
        "priority",
        "index",
        "oper_key",
        "system_priority",
        "system_id",
        "flag",
    ),
    "Actor Partner Priority Oper-Key SystemID Flag": (
        "partner",
        "priority",
        "oper_key",
        "system_priority",
        "system_id",
        "flag",
    ),
}
_PORT = re.compile(rf"({INTERFACE_NAME})(?:\(([^)]+)\))?")
_LABELS = {
    "Creation Mode": "creation_mode",
    "Aggregation Mode": "aggregation_mode",
    "Loadsharing Type": "loadsharing_type",
}


def _property(entry: dict, row: str) -> None:
    label, sep, value = row.partition(":")
    value = value.strip()
    if label in _LABELS and sep:
        if populated(value):
            insert(entry, _LABELS[label], value, row)
    elif label == "Management VLANs" and sep:
        if populated(value) or value.lower() == "none":
            insert(
                entry,
                "management_vlans",
                value.split() if populated(value) else [],
                row,
            )
    elif label == "System ID" and sep:
        for key, field in zip(
            ("system_priority", "system_id"), _system(value, row), strict=True
        ):
            if populated(field):
                insert(entry, key, field, row)
    else:
        raise ValueError(f"Invalid aggregate field: {row}")


def _system(value: str, row: str) -> tuple[str, str]:
    if not populated(value):
        return "", ""
    match = SYSTEM.fullmatch(value)
    if not match:
        raise ValueError(f"Invalid system ID: {row}")
    return match[1], match[2]


def _member_rows(rows: list[str], width: int) -> list[str]:
    data: list[str] = []
    for row in rows:
        if SEPARATOR_DASH_RE.fullmatch(row):
            continue
        if data and len(data[-1]) >= width and _PORT.fullmatch(data[-1]):
            data[-1] += " " + row
        else:
            data.append(row)
    return data


def _members(rows: list[str], side: str) -> dict[str, Member]:
    heading = " ".join(rows[0].split()) if rows else ""
    keys = _HEADERS.get(heading)
    if not keys or (side == "local") != heading.startswith("Port "):
        raise ValueError(f"Invalid {side} heading: {heading}")
    members: dict[str, Member] = {}
    starts = [m.start() for m in re.finditer(r"\S+", rows[0])]
    for row in _member_rows(rows[1:], starts[1]):
        # A remote SystemID consists of two words in one column.
        name, *values = re.split(r"(?<!,)\s+", row)
        if len(values) < len(starts) - 1:
            if len(name) > starts[1]:
                tail = row[len(name) :].lstrip()
                values = columns(tail, [start - starts[1] for start in starts[1:]])
            else:
                name, *values = columns(row, starts)
        if side == "remote":
            values[-2:-1] = _system(values[-2], row)
        match = _PORT.fullmatch(name)
        if not match or not any(values) or len(values) != len(keys):
            raise ValueError(f"Invalid member port: {row}")
        member = cast(
            Member,
            cells(
                row, keys, values, numbers=("priority", "index", "partner", "oper_key")
            ),
        )
        if match[2]:
            member["annotation"] = match[2]
        insert(members, port(match[1], row), member, row)
    if not members:
        raise ValueError(f"Missing port rows: {heading}")
    return members


def _aggregate(rows: list[str]) -> Aggregate:
    entry: dict = {}
    while rows and rows[0] not in ("Local:", "Remote:"):
        _property(entry, rows.pop(0))
    if rows:
        for header, data in blocks(rows, re.compile(r"(Local|Remote):")):
            side = header[1].lower()
            insert(entry, side, _members(data, side), header[0])
    return cast(Aggregate, entry)


@register(OS.HP_COMWARE, "display link-aggregation verbose")
class DisplayLinkAggregationVerboseParser(
    BaseParser[
        DisplayLinkAggregationVerboseResult,
        "DisplayLinkAggregationVerboseResultWithNulls",
    ]
):
    """Parse 'display link-aggregation verbose'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LAG, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayLinkAggregationVerboseResult:
        """Parse the output of 'display link-aggregation verbose'."""
        interfaces: dict[str, Aggregate] = {}
        for header, rows in blocks(aggregation_rows(output), AGGREGATE):
            if not rows:
                raise ValueError(f"Missing aggregate details: {header[0]}")
            insert(interfaces, port(header[1], header[0]), _aggregate(rows), header[0])
        return {"interfaces": interfaces}
