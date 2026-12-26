"""Parse Junos 'show class-of-service interface <interface>' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._interface_tables import (
    blocks,
    counters,
    insert,
    interface_name,
    lines_for,
    number,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_class_of_service_interface import (
        ShowClassOfServiceInterfaceResultWithNulls,
    )


ObjectName = Annotated[str, SchemaDoc("Class-of-service object name.")]


class ServiceObject(TypedDict):
    """One class-of-service object on a logical interface."""

    object: str
    type: NotRequired[str]
    index: NotRequired[int]


class LogicalInterface(TypedDict):
    """Logical unit with its class-of-service objects."""

    index: NotRequired[int]
    objects: NotRequired[dict[ObjectName, ServiceObject]]


class ClassOfService(TypedDict):
    """Queue capacity, scheduler, and logical interfaces."""

    interface_index: NotRequired[int]
    queues_supported: NotRequired[int]
    maximum_usable_queues: NotRequired[int]
    queues_in_use: NotRequired[int]
    exclude_aggregate_overhead_bytes: NotRequired[str]
    logical_interface_aggregate_statistics: NotRequired[str]
    shaping_rate_bps: NotRequired[int]
    scheduler_map: NotRequired[str]
    scheduler_map_index: NotRequired[int]
    congestion_notification: NotRequired[str]
    logical_interfaces: NotRequired[dict[InterfaceName, LogicalInterface]]


class ShowClassOfServiceInterfaceResult(TypedDict):
    """Class-of-service configuration by physical interface."""

    interfaces: dict[InterfaceName, ClassOfService]


_SETTINGS = (
    (
        r"Queues supported: (\S+), Queues in use: (\S+)",
        ("queues_supported", "queues_in_use"),
    ),
    (
        r"Maximum usable queues: (\S+), Queues in use: (\S+)",
        ("maximum_usable_queues", "queues_in_use"),
    ),
    (r"Exclude aggregate overhead bytes: (.+)", ("exclude_aggregate_overhead_bytes",)),
    (
        r"Logical interface aggregate statistics: (.+)",
        ("logical_interface_aggregate_statistics",),
    ),
    (r"Shaping rate: (\S+) bps", ("shaping_rate_bps",)),
    (r"Scheduler map: (.+), Index: (\S+)", ("scheduler_map", "scheduler_map_index")),
    (r"Congestion-notification: (.+)", ("congestion_notification",)),
)


_NUMERIC_SETTINGS = {
    "queues_supported",
    "queues_in_use",
    "maximum_usable_queues",
    "shaping_rate_bps",
    "scheduler_map_index",
}


def _settings(lines: list[str], index: str) -> ClassOfService:
    fields: dict[str, object] = dict(counters(lines[0], [index], ("interface_index",)))
    for line in lines[1:]:
        for pattern, keys in _SETTINGS:
            if match := re.fullmatch(pattern, line):
                for key, value in zip(keys, match.groups(), strict=True):
                    if not populated(value):
                        continue
                    if key in _NUMERIC_SETTINGS and not value.isdecimal():
                        raise ValueError(f"Invalid number: {line}")
                    insert(
                        fields,
                        key,
                        int(value) if key in _NUMERIC_SETTINGS else value,
                        line,
                    )
                break
        else:
            raise ValueError(f"Invalid class-of-service setting: {line}")
    return cast(ClassOfService, fields)


def _unit(lines: list[str], entry: ClassOfService) -> None:
    match = re.fullmatch(r"Logical interface: (\S+), Index: (\S+)", lines[0])
    if not match:
        raise ValueError(f"Invalid logical interface: {lines[0]}")
    unit = cast(LogicalInterface, counters(lines[0], [match[2]], ("index",)))
    insert(
        entry.setdefault("logical_interfaces", {}),
        interface_name(match[1]),
        unit,
        lines[0],
    )
    if len(lines) == 1:
        return
    if " ".join(lines[1].split()) != "Object Name Type Index":
        raise ValueError(f"Invalid object heading: {lines[1]}")
    heading = lines[1]
    rows = iter(lines[2:])
    for line in rows:
        if len(line.split()) == 2 and len(line) >= heading.index("Type"):
            line += " " + next(rows, "")
        parts = line.split()
        if len(parts) not in (3, 4) or (
            len(parts) == 3 and line.rindex(parts[2]) < heading.index("Type")
        ):
            raise ValueError(f"Invalid object: {line}")
        obj = ServiceObject(object=parts[0])
        if len(parts) == 3 and line.rindex(parts[2]) >= heading.index("Index"):
            parts.insert(2, "")
        if populated(parts[2]):
            obj["type"] = parts[2]
        if len(parts) == 4 and populated(parts[3]):
            obj["index"] = number(parts[3], line)
        insert(unit.setdefault("objects", {}), parts[1], obj, line)


@register(
    OS.JUNIPER_JUNOS,
    r"show class-of-service interface (?P<interface>[a-zA-Z][\w./:-]*)",
    doc_template="show class-of-service interface <interface>",
)
class ShowClassOfServiceInterfaceParser(
    BaseParser[
        ShowClassOfServiceInterfaceResult, "ShowClassOfServiceInterfaceResultWithNulls"
    ]
):
    """Read show class-of-service interface <interface> on Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowClassOfServiceInterfaceResult:
        """Group scheduler settings and classifiers by interface."""
        lines = lines_for(output, r"show class-of-service interface \S+")
        interfaces: dict[str, ClassOfService] = {}
        for block in blocks(lines, "Physical interface:"):
            sections = blocks(block, "Logical interface:")
            physical = next(sections)
            match = re.fullmatch(
                r"Physical interface: (\S+), Index: (\S+)", physical[0]
            )
            if not match:
                raise ValueError(f"Invalid physical interface: {physical[0]}")
            entry = _settings(physical, match[2])
            insert(interfaces, interface_name(match[1]), entry, physical[0])
            for unit in sections:
                _unit(unit, entry)
        if not interfaces:
            raise ValueError("No class-of-service interfaces")
        return {"interfaces": interfaces}
