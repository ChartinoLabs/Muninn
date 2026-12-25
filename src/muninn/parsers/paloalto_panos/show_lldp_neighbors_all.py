"""Parser for 'show lldp neighbors all' on PAN-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, labeled_fields
from muninn.registry import register
from muninn.schema import LocalInterface, PortId, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.paloalto_panos.show_lldp_neighbors_all import (
        ShowLldpNeighborsAllResultWithNulls,
    )

ChassisId = Annotated[str, SchemaDoc("Neighbor's chassis ID.")]


class NeighborEntry(TypedDict):
    """LLDP advertisement and optional management information."""

    chassis_type: str
    port_type: str
    port_description: NotRequired[str]
    ttl: NotRequired[int]
    system_name: NotRequired[str]
    system_description: NotRequired[str]
    supported_capabilities: NotRequired[list[str]]
    enabled_capabilities: NotRequired[list[str]]
    management_address_type: NotRequired[str]
    management_address: NotRequired[str]
    interface_number: NotRequired[int]
    interface_type: NotRequired[str]
    oid: NotRequired[str]


class LocalEntry(TypedDict):
    """Local information and neighbors by chassis and remote port."""

    index: int
    local_port_id: str
    neighbors: NotRequired[dict[ChassisId, dict[PortId, NeighborEntry]]]


class ShowLldpNeighborsAllResult(TypedDict):
    """Local interfaces, including ports with no advertised neighbor."""

    interfaces: dict[LocalInterface, LocalEntry]


_LABELS = {
    "Chassis type",
    "Chassis ID",
    "Port type",
    "Port ID",
    "Port description",
    "TTL",
    "System name",
    "System description",
    "Supported",
    "Enabled",
    "Management address type",
    "Management address",
    "Interface number",
    "Interface type",
    "oid",
}
_REQUIRED = {"Chassis type", "Chassis ID", "Port type", "Port ID"}


def _neighbor_fields(lines: list[str]) -> dict[str, str]:
    # Advertised descriptions may contain their own labels, URLs and newlines.
    fields: list[str] = []
    description = False
    for line in lines:
        if line == "System capabilities:":
            description = False
        elif description and line.partition(":")[0] not in _LABELS:
            fields[-1] += "\n" + line
        else:
            fields.append(line)
            description = line.startswith("System description:")
    values = labeled_fields(fields, _LABELS)
    if missing := _REQUIRED.difference(values):
        raise ValueError(f"Missing LLDP fields {sorted(missing)} in {lines}")
    return values


def _number(fields: dict[str, str], label: str) -> int:
    if not fields[label].isdecimal():
        raise ValueError(f"Invalid {label}: {fields[label]}")
    return int(fields[label])


def _neighbor(fields: dict[str, str]) -> NeighborEntry:
    entry = NeighborEntry(
        chassis_type=fields["Chassis type"],
        port_type=fields["Port type"],
    )
    if "TTL" in fields:
        entry["ttl"] = _number(fields, "TTL")
    if value := fields.get("Port description"):
        entry["port_description"] = value
    if value := fields.get("System name"):
        entry["system_name"] = value
    if value := fields.get("System description"):
        entry["system_description"] = value
    if value := fields.get("Supported"):
        entry["supported_capabilities"] = value.replace(",", " ").split()
    if value := fields.get("Enabled"):
        entry["enabled_capabilities"] = value.replace(",", " ").split()
    _add_management(entry, fields)
    return entry


def _add_management(entry: NeighborEntry, fields: dict[str, str]) -> None:
    if value := fields.get("Management address type"):
        entry["management_address_type"] = value
    if value := fields.get("Management address"):
        entry["management_address"] = value
    if "Interface number" in fields:
        entry["interface_number"] = _number(fields, "Interface number")
    if value := fields.get("Interface type"):
        entry["interface_type"] = value
    if value := fields.get("oid"):
        entry["oid"] = value


def _add_local(interfaces: dict[str, LocalEntry], lines: list[str]) -> None:
    if len(lines) < 3 or (len(lines) > 3 and lines[3] != "Neighbor information:"):
        raise ValueError(f"Invalid LLDP local information: {lines[:4]}")
    match = re.fullmatch(r"Index\s+(\d+)", lines[0])
    local = labeled_fields(lines[1:3], {"Local interface", "Local Port ID"})
    if not match or len(local) != 2:
        raise ValueError(f"Incomplete LLDP local information: {lines[:3]}")
    name = canonical_interface_name(local["Local interface"], os=OS.PALOALTO_PANOS)
    port_id = local["Local Port ID"]
    index = int(match[1])
    if name in interfaces and (
        len(lines) <= 4 or not interfaces[name].get("neighbors")
    ):
        raise ValueError(f"Duplicate LLDP local interface: {name}")
    entry = interfaces.setdefault(name, LocalEntry(index=index, local_port_id=port_id))
    if entry["index"] != index or entry["local_port_id"] != port_id:
        raise ValueError(f"Inconsistent LLDP local information: {lines[:3]}")
    if len(lines) == 3:
        return
    entry.setdefault("neighbors", {})
    if len(lines) == 4:
        return
    values = _neighbor_fields(lines[4:])
    ports = entry["neighbors"].setdefault(values["Chassis ID"], {})
    port = canonical_interface_name(values["Port ID"], os=OS.PALOALTO_PANOS)
    if port in ports:
        raise ValueError(f"Duplicate LLDP neighbor on {name}, Port ID: {port}")
    ports[port] = _neighbor(values)


@register(OS.PALOALTO_PANOS, "show lldp neighbors all")
class ShowLldpNeighborsAllParser(
    BaseParser[ShowLldpNeighborsAllResult, "ShowLldpNeighborsAllResultWithNulls"]
):
    """Parse PAN-OS LLDP local and remote information."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> ShowLldpNeighborsAllResult:
        """Keep each local port even if the neighbor section is empty."""
        interfaces: dict[str, LocalEntry] = {}
        output = "\n".join(cli_lines(output, cls.command))
        blocks = re.split(r"(?m)^[ \t]*Local information:$", output)
        if blocks[0].strip() or len(blocks) == 1:
            raise ValueError(f"Expected LLDP local information: {blocks[0]}")
        for block in blocks[1:]:
            lines = [line.strip() for line in block.splitlines() if line.strip()]
            _add_local(interfaces, lines)
        return {"interfaces": interfaces}
