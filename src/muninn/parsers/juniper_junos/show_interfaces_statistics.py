"""Parse Junos 'show interfaces statistics' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._interface_details import (
    LogicalInterface,
    PhysicalInterface,
    logical_interface,
    physical_field,
)
from muninn.parsers.juniper_junos._interface_tables import (
    blocks,
    counters,
    insert,
    lines_for,
    physical_header,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_interfaces_statistics import (
        ShowInterfacesStatisticsResultWithNulls,
    )


class LogicalInterfaceEntry(LogicalInterface):
    """Unit counters, zone, and host-inbound services."""

    input_packets: NotRequired[int]
    output_packets: NotRequired[int]
    security_zone: NotRequired[str]
    allowed_host_inbound_traffic: NotRequired[list[str]]


class PhysicalInterfaceEntry(PhysicalInterface):
    """Counters and rates on physical interfaces."""

    input_rate_bps: NotRequired[int]
    input_rate_pps: NotRequired[int]
    output_rate_bps: NotRequired[int]
    output_rate_pps: NotRequired[int]
    input_packets: NotRequired[int]
    output_packets: NotRequired[int]
    input_errors: NotRequired[int]
    output_errors: NotRequired[int]
    logical_interfaces: NotRequired[dict[InterfaceName, LogicalInterfaceEntry]]


class ShowInterfacesStatisticsResult(TypedDict):
    """Statistics by physical interface and logical unit."""

    interfaces: dict[InterfaceName, PhysicalInterfaceEntry]


_COUNTERS = (
    (r"Input rate\s*:\s+(\S+) bps \((\S+) pps\)", ("input_rate_bps", "input_rate_pps")),
    (
        r"Output rate\s*:\s+(\S+) bps \((\S+) pps\)",
        ("output_rate_bps", "output_rate_pps"),
    ),
    (r"Input errors: (\S+), Output errors: (\S+)", ("input_errors", "output_errors")),
)
_PACKETS = (
    (r"Input packets\s*:\s+(\S+)", ("input_packets",)),
    (r"Output packets\s*:\s+(\S+)", ("output_packets",)),
)


def _counter(fields: dict[str, object], line: str, *, logical: bool) -> bool:
    for pattern, keys in _PACKETS if logical else _COUNTERS + _PACKETS:
        if match := re.fullmatch(pattern, line):
            for key, value in counters(line, list(match.groups()), keys).items():
                insert(fields, key, value, line)
            return True
    return False


def _logical(block: list[str]) -> LogicalInterfaceEntry:
    unit, lines = logical_interface(block)
    fields = cast(dict[str, object], unit)
    for line in lines:
        if _counter(fields, line, logical=True):
            continue
        if line.startswith("Security: Zone: "):
            if populated(zone := line.removeprefix("Security: Zone: ")):
                insert(fields, "security_zone", zone, line)
        elif match := re.fullmatch(r"Allowed host-inbound traffic\s*:\s+(.+)", line):
            if populated(match[1]):
                insert(fields, "allowed_host_inbound_traffic", match[1].split(), line)
        else:
            raise ValueError(f"Invalid logical interface statistic: {line}")
    return cast(LogicalInterfaceEntry, fields)


def _physical(block: list[str]) -> tuple[str, PhysicalInterfaceEntry]:
    sections = blocks(block, "Logical interface ")
    lines = next(sections)
    name, state = physical_header(lines[0])
    fields = cast(dict[str, object], state)
    for line in lines[1:]:
        if not physical_field(fields, line) and not _counter(
            fields, line, logical=False
        ):
            raise ValueError(f"Invalid physical interface statistic: {line}")
    entry = cast(PhysicalInterfaceEntry, fields)
    for logical in sections:
        unit = _logical(logical)
        insert(
            entry.setdefault("logical_interfaces", {}), unit["name"], unit, logical[0]
        )
    return name, entry


def _join_services(lines: list[str]) -> list[str]:
    """Keep wrapped host-inbound services within their logical unit."""
    joined: list[str] = []
    indent = None
    for line in lines:
        if (
            indent is not None
            and line.startswith(indent)
            and re.fullmatch(r"[\w-]+(?:\s+[\w-]+)*", line.strip())
        ):
            joined[-1] += " " + line.strip()
        else:
            joined.append(line)
        match = re.match(r"(\s*)Allowed host-inbound traffic\s*:", line)
        indent = match[1] if match else None
    return joined


@register(OS.JUNIPER_JUNOS, "show interfaces statistics")
class ShowInterfacesStatisticsParser(
    BaseParser[
        ShowInterfacesStatisticsResult, "ShowInterfacesStatisticsResultWithNulls"
    ]
):
    """Read show interfaces statistics on Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesStatisticsResult:
        """Read physical interfaces and their logical statistics."""
        interfaces: dict[str, PhysicalInterfaceEntry] = {}
        lines = lines_for(output, cls.command)
        for block in blocks(_join_services(lines), "Physical interface:"):
            name, entry = _physical(block)
            insert(interfaces, name, entry, block[0])
        if not interfaces:
            raise ValueError("Missing interface statistics")
        return {"interfaces": interfaces}
