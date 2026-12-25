"""Parser for 'show ethernet-switching table' on Junos."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, populated, unwrap_names
from muninn.patterns import MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_ethernet_switching_table import (
        ShowEthernetSwitchingTableResultWithNulls,
    )

RoutingInstance = Annotated[str, SchemaDoc("Routing instance name.")]
VlanName = Annotated[str, SchemaDoc("VLAN name.")]
MacAddress = Annotated[str, SchemaDoc("MAC address in the switching table.")]


class MacEntry(TypedDict):
    """Forwarding information for one MAC address and logical interface."""

    flags: str
    age: NotRequired[int]
    nh_index: NotRequired[int]
    rtr_id: NotRequired[int]


class InstanceEntry(TypedDict):
    """Forwarding entries by VLAN, MAC address, and logical interface."""

    vlans: dict[VlanName, dict[MacAddress, dict[InterfaceName, MacEntry]]]


class ShowEthernetSwitchingTableResult(TypedDict):
    """Printed totals and per-instance switching tables."""

    entries: int
    learned: int
    routing_instances: dict[RoutingInstance, InstanceEntry]


_TOTALS = re.compile(r"Ethernet switching table\s*:\s*(\d+) entries,\s*(\d+) learned")
_INSTANCE = re.compile(r"Routing instance\s*:\s*(\S+)")
_ROW = re.compile(
    rf"(\S+)\s+({MAC_ADDRESS_COLON})\s+(\S+)\s+(?:(\S+)\s+)?"
    r"([a-zA-Z]\S*\.\d+)(?:\s+(\S+))?(?:\s+(\S+))?"
)
_HEADERS = {
    "Vlan MAC MAC Age Logical": False,
    "Vlan MAC MAC Age Logical NH RTR": True,
}


def _add_mac(instance: InstanceEntry, line: str, *, rtr: int) -> None:
    row = _ROW.fullmatch(line)
    if not row or (not rtr and row[6]):
        raise ValueError(f"Invalid MAC row: {line}")
    interface = canonical_interface_name(row[5], os=OS.JUNIPER_JUNOS)
    ports = instance["vlans"].setdefault(row[1], {}).setdefault(row[2], {})
    if interface in ports:
        raise ValueError(f"Duplicate MAC row: {line}")
    entry = MacEntry(flags=row[3])
    try:
        if populated(row[4]):
            entry["age"] = int(row[4])
        nh, router = row[6], row[7]
        if nh and not router and row.start(6) >= rtr - 1:
            nh, router = None, nh
        if populated(nh):
            entry["nh_index"] = int(nh)
        if populated(router):
            entry["rtr_id"] = int(router)
    except ValueError as exc:
        raise ValueError(f"Invalid MAC row: {line}") from exc
    ports[interface] = entry


def _parse_instances(lines: list[str]) -> dict[str, InstanceEntry]:
    instances: dict[str, InstanceEntry] = {}
    instance = None
    rtr = None
    for raw in unwrap_names(lines):
        line = raw.strip()
        heading = " ".join(line.split())
        if match := _INSTANCE.fullmatch(line):
            if match[1] in instances:
                raise ValueError(f"Duplicate routing instance: {line}")
            instance = instances[match[1]] = InstanceEntry(vlans={})
            rtr = None
        elif heading in _HEADERS:
            rtr = line.index("RTR") if _HEADERS[heading] else 0
        elif heading in {
            "name address flags interface",
            "name address flags interface Index ID",
        }:
            continue
        elif instance is not None and rtr is not None:
            _add_mac(instance, line, rtr=rtr)
        else:
            raise ValueError(f"Invalid switching table line: {line}")
    if not instances:
        raise ValueError("Missing routing instance")
    return instances


@register(OS.JUNIPER_JUNOS, "show ethernet-switching table")
class ShowEthernetSwitchingTableParser(
    BaseParser[
        ShowEthernetSwitchingTableResult, "ShowEthernetSwitchingTableResultWithNulls"
    ]
):
    """Parse Junos MAC forwarding tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.MAC}
    )

    @classmethod
    def parse(cls, output: str) -> ShowEthernetSwitchingTableResult:
        """Read the totals and both logical interface table formats."""
        lines = cli_lines(output, cls.command)
        if (
            lines
            and lines[0].startswith("MAC flags (")
            and len(lines) > 1
            and lines[1].strip().startswith("SE - ")
        ):
            lines = lines[2:]
        if lines and re.fullmatch(r"\{master:\d+\}", lines[-1]):
            lines.pop()
        if not lines or not (summary := _TOTALS.fullmatch(lines[0])):
            raise ValueError("Missing Ethernet switching table totals")
        return ShowEthernetSwitchingTableResult(
            entries=int(summary[1]),
            learned=int(summary[2]),
            routing_instances=_parse_instances(lines[1:]),
        )
