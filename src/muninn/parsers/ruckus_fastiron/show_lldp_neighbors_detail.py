"""Parse Ruckus FastIron 'show lldp neighbors detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.ruckus_fastiron._fastiron import (
    blocks,
    insert,
    lines,
    match_row,
    number,
    port,
)
from muninn.registry import register
from muninn.schema import LocalInterface, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ruckus_fastiron.show_lldp_neighbors_detail import (
        ShowLldpNeighborsDetailResultWithNulls,
    )


NeighborId = Annotated[str, SchemaDoc("Neighbor identifier on the local port.")]
AddressType = Annotated[str, SchemaDoc("Management address type.")]


class Neighbor(TypedDict):
    """Remaining TTL and advertised LLDP attributes."""

    ttl_seconds: NotRequired[int]
    chassis_id_type: NotRequired[str]
    chassis_id: NotRequired[str]
    port_id_type: NotRequired[str]
    port_id: NotRequired[str]
    time_to_live_seconds: NotRequired[int]
    system_name: NotRequired[str]
    port_description: NotRequired[str]
    system_capabilities: NotRequired[list[str]]
    enabled_capabilities: NotRequired[list[str]]
    mac_phy: NotRequired[str]
    advertised_capabilities: NotRequired[list[str]]
    operational_mau_type: NotRequired[str]
    link_aggregation: NotRequired[str]
    aggregated_port_ifindex: NotRequired[int]
    maximum_frame_size_octets: NotRequired[int]
    port_vlan_id: NotRequired[int]
    management_addresses: NotRequired[dict[AddressType, list[str]]]


class ShowLldpNeighborsDetailResult(TypedDict):
    """LLDP details by local port and neighbor identifier."""

    neighbors: dict[LocalInterface, dict[NeighborId, Neighbor]]


_TEXT = {
    "System name": "system_name",
    "Port description": "port_description",
    "802.3 MAC/PHY": "mac_phy",
    "Operational MAU type": "operational_mau_type",
}
_CAPABILITIES = {
    "System capabilities": "system_capabilities",
    "Enabled capabilities": "enabled_capabilities",
    "Advertised capabilities": "advertised_capabilities",
}
_NUMERIC = {
    "Port VLAN ID": ("port_vlan_id", ""),
    "Time to live": ("time_to_live_seconds", " seconds"),
    "Maximum frame size": ("maximum_frame_size_octets", " octets"),
}


_LABELS = {*_TEXT, *_CAPABILITIES, *_NUMERIC, "Link aggregation"}


def _attribute(entry: dict, label: str, value: str, row: str) -> None:
    if label not in _LABELS:
        raise ValueError(f"Invalid LLDP field: {row}")
    if not populated(value):
        return
    if label in _TEXT:
        insert(entry, _TEXT[label], value, row)
    elif label in _CAPABILITIES:
        items = [item.strip() for item in value.split(",")]
        insert(entry, _CAPABILITIES[label], items, row)
    elif label in _NUMERIC:
        key, suffix = _NUMERIC[label]
        value = value.removesuffix(suffix)
        if populated(value):
            insert(entry, key, number(value, row), row)
    else:
        aggregation = re.fullmatch(
            r"([^()]+?)(?: \(aggregated port ifIndex: (\S+)\))?", value
        )
        if not aggregation:
            raise ValueError(f"Invalid aggregation: {row}")
        insert(entry, "link_aggregation", aggregation[1], row)
        if populated(aggregation[2]):
            insert(entry, "aggregated_port_ifindex", number(aggregation[2], row), row)


def _detail(header: re.Match[str], rows: list[str]) -> Neighbor:
    entry: dict = {}
    if populated(header[2]):
        entry["ttl_seconds"] = number(header[2], header[0])
    for row in rows:
        label, value = match_row(r"(?:\+ )?([^:]+?)\s*:\s*(.*)", row).groups()
        typed = re.fullmatch(r"(Chassis ID|Port ID|Management address) \((.+)\)", label)
        value = value.strip('"')
        if not typed:
            _attribute(entry, label, value, row)
        elif not populated(value):
            continue
        elif typed[1] == "Management address":
            addresses = entry.setdefault("management_addresses", {}).setdefault(
                typed[2], []
            )
            if value in addresses:
                raise ValueError(f"Duplicate management address: {row}")
            addresses.append(value)
        else:
            key = "chassis_id" if typed[1] == "Chassis ID" else "port_id"
            insert(entry, key, value, row)
            entry[key + "_type"] = typed[2]
    return cast(Neighbor, entry)


@register(OS.RUCKUS_FASTIRON, "show lldp neighbors detail")
class ShowLldpNeighborsDetailParser(
    BaseParser[ShowLldpNeighborsDetailResult, "ShowLldpNeighborsDetailResultWithNulls"]
):
    """Parse 'show lldp neighbors detail'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> ShowLldpNeighborsDetailResult:
        """Parse the output of 'show lldp neighbors detail'."""
        neighbors: dict[str, dict[str, Neighbor]] = {}
        for local, rows in blocks(lines(output, cls.command), r"Local port: (\S+)"):
            entries = neighbors.setdefault(port(local[1], local[0]), {})
            for header, body in blocks(rows, r"Neighbor: (\S+), TTL (\S+) seconds"):
                insert(entries, header[1], _detail(header, body), header[0])
        return {"neighbors": neighbors}
