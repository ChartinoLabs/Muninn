"""Parser for 'show route instance' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._route_output import (
    COUNT,
    RoutingInstance,
    TableName,
    blocks,
    counters,
    insert_unique,
    output_lines,
    unwrap,
)
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_route_instance import (
        ShowRouteInstanceResultWithNulls,
    )


class InstanceTable(TypedDict):
    """Route totals and activity in a primary RIB."""

    total_routes: NotRequired[int]
    active_routes: NotRequired[int]
    holddown: NotRequired[int]
    hidden: NotRequired[int]


class InstanceEntry(TypedDict):
    """Routing instance properties and optional interface and table sections."""

    type: str
    router_id: NotRequired[str]
    state: NotRequired[str]
    interfaces: NotRequired[list[str]]
    tables: NotRequired[dict[TableName, InstanceTable]]


class ShowRouteInstanceResult(TypedDict):
    """Routing instances by name."""

    routing_instances: dict[RoutingInstance, InstanceEntry]


_TABLE = re.compile(
    rf"(\S+)\s*:\s+({COUNT}) routes? "
    rf"\(({COUNT}) active, ({COUNT}) holddown, ({COUNT}) hidden\)"
)
_INSTANCE = re.compile(r"(?!Tables:|Interfaces:)(\S+):")
_TYPE = re.compile(r"Type:\s+(\S+)\s+State:\s+(.+)")


def _sections(entry: InstanceEntry, rows: list[str]) -> None:
    for section, lines in blocks(rows, re.compile(r"(Interfaces|Tables):")):
        if section[1] == "Interfaces" and "interfaces" not in entry:
            entry["interfaces"] = []
            for line in lines:
                if not re.fullmatch(r"\S+\.\d+", line) or line in entry["interfaces"]:
                    raise ValueError(f"Invalid or duplicate interface: {line}")
                entry["interfaces"].append(
                    canonical_interface_name(line, os=OS.JUNIPER_JUNOS)
                )
        elif section[1] == "Tables" and "tables" not in entry:
            entry["tables"] = {}
            for line in lines:
                if not (m := _TABLE.fullmatch(line)):
                    raise ValueError(f"Invalid instance table: {line}")
                keys = ("total_routes", "active_routes", "holddown", "hidden")
                table = cast(InstanceTable, counters(keys, m.groups()[1:]))
                insert_unique(entry["tables"], m[1], table, line)
        else:
            raise ValueError(f"Duplicate section: {section[0]}")


def _detail(lines: list[str]) -> dict[str, InstanceEntry]:
    instances: dict[str, InstanceEntry] = {}
    for name, rows in blocks(lines, _INSTANCE):
        router = re.fullmatch(r"Router ID:\s+(\S+)", rows[0]) if rows else None
        if router:
            rows.pop(0)
        if not rows or not (m := _TYPE.fullmatch(rows[0])):
            raise ValueError(f"Missing instance type for {name[1]}: {rows[:1]}")
        entry = InstanceEntry(type=m[1])
        if populated(m[2]):
            entry["state"] = m[2]
        if router and populated(router[1]):
            entry["router_id"] = router[1]
        _sections(entry, rows[1:])
        insert_unique(instances, name[1], entry, name[0])
    return instances


def _summary(lines: list[str]) -> dict[str, InstanceEntry]:
    if (
        len(lines) < 3
        or " ".join(lines[1].split()) != "Primary RIB Active/holddown/hidden"
    ):
        raise ValueError(f"Invalid instance headings: {lines[:2]}")
    instances: dict[str, InstanceEntry] = {}
    body = list(unwrap(lines[2:], r"\S+", rf"(?:[^/\s]+|{COUNT}/{COUNT}/{COUNT})"))
    for name, rows in blocks(body, re.compile(r"(\S+)\s+([^/\s]+)")):
        entry = InstanceEntry(type=name[2])
        for line in rows:
            if not (m := re.fullmatch(rf"(\S+)\s+({COUNT})/({COUNT})/({COUNT})", line)):
                raise ValueError(f"Invalid primary RIB: {line}")
            table = cast(
                InstanceTable,
                counters(("active_routes", "holddown", "hidden"), m.groups()[1:]),
            )
            insert_unique(entry.setdefault("tables", {}), m[1], table, line)
        insert_unique(instances, name[1], entry, name[0])
    return instances


@register(
    OS.JUNIPER_JUNOS,
    r"show route instance (?P<name>[^\s|]+)",
    doc_template="show route instance <name>",
)
@register(OS.JUNIPER_JUNOS, "show route instance detail")
class ShowRouteInstanceParser(
    BaseParser[ShowRouteInstanceResult, "ShowRouteInstanceResultWithNulls"]
):
    """Parse named and detailed Junos routing instances."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING, ParserTag.VRF})

    @classmethod
    def parse(cls, output: str) -> ShowRouteInstanceResult:
        """Parse named and detailed Junos routing instances."""
        lines = output_lines(output)
        if lines[0].split() == ["Instance", "Type"]:
            return ShowRouteInstanceResult(routing_instances=_summary(lines))
        return ShowRouteInstanceResult(routing_instances=_detail(lines))
