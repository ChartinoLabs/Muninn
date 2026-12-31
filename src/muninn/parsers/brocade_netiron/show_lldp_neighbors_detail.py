"""Parse Brocade NetIron 'show lldp neighbors detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.brocade_netiron._netiron_fields import (
    MISSING,
    blocks,
    cells,
    fields,
    insert,
    lines,
    match,
    port,
)
from muninn.registry import register
from muninn.schema import LocalInterface, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.brocade_netiron.show_lldp_neighbors_detail import (
        ShowLldpNeighborsDetailResultWithNulls,
    )


NeighborId = Annotated[str, SchemaDoc("Neighbor identifier on the local port.")]
AddressType = Annotated[str, SchemaDoc("Management address subtype.")]


class Neighbor(TypedDict):
    """Remaining TTL and advertised LLDP information."""

    ttl_seconds: NotRequired[int]
    chassis_id_type: NotRequired[str]
    chassis_id: NotRequired[str]
    port_id_type: NotRequired[str]
    port_id: NotRequired[str]
    time_to_live_seconds: NotRequired[int]
    system_name: NotRequired[str]
    port_description: NotRequired[str]
    system_description: NotRequired[str]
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
    power_via_mdi: NotRequired[str]


class ShowLldpNeighborsDetailResult(TypedDict):
    """LLDP neighbors by local port and neighbor ID."""

    total_neighbors: NotRequired[int]
    neighbors: dict[LocalInterface, dict[NeighborId, Neighbor]]


_TLVS = {
    r"Chassis ID \((.+?)\): (.+)": ("chassis_id_type", "chassis_id"),
    r"Port ID \((.+?)\): (.+)": ("port_id_type", "port_id"),
    r"Time to live: (\S+) seconds": ("time_to_live_seconds",),
    r"System name\s*:\s*(.+)": ("system_name",),
    r"Port description\s*:\s*(.+)": ("port_description",),
    r"System description\s*:\s*(.+)": ("system_description",),
    r"System capabilities\s*:\s*(.+)": ("system_capabilities",),
    r"Enabled capabilities\s*:\s*(.+)": ("enabled_capabilities",),
    r"802\.3 MAC/PHY\s*:\s*(.+)": ("mac_phy",),
    r"Advertised capabilities\s*:\s*(.+)": ("advertised_capabilities",),
    r"Operational MAU type\s*:\s*(.+)": ("operational_mau_type",),
    r"Link aggregation:\s*(.+?)(?: \(aggregated port ifIndex: (\S+)\))?": (
        "link_aggregation",
        "aggregated_port_ifindex",
    ),
    r"Maximum frame size: (\S+) octets": ("maximum_frame_size_octets",),
    r"Port VLAN ID: (.+)": ("port_vlan_id",),
    r"802\.3 Power via MDI:\s*(.+)": ("power_via_mdi",),
}
_NUMBERS = (
    "time_to_live_seconds",
    "aggregated_port_ifindex",
    "maximum_frame_size_octets",
    "port_vlan_id",
)
_LISTS = ("system_capabilities", "enabled_capabilities", "advertised_capabilities")


def _unfold(rows: list[str]) -> list[str]:
    result: list[str] = []
    for row in rows:
        if result and result[-1].endswith("\\"):
            if not row.endswith(("\\", '"')):
                raise ValueError(f"Invalid LLDP continuation: {row}")
            result[-1] = result[-1][:-1] + row
        elif (
            result
            and result[-1].startswith("Advertised capabilities")
            and result[-1].endswith(",")
        ):
            if not re.fullmatch(r"[^,\s]+(?:,\s*[^,\s]+)*,?", row):
                raise ValueError(f"Invalid advertised capabilities: {row}")
            result[-1] += " " + row
        else:
            result.append(row.removeprefix("+ "))
    if result and result[-1].endswith(("\\", ",")):
        raise ValueError(f"Incomplete LLDP field: {result[-1]}")
    return result


def _neighbor(label: re.Match[str], rows: list[str]) -> Neighbor:
    entry = cast(
        Neighbor,
        cells(label[0], ("ttl_seconds",), (label[2],), numbers=("ttl_seconds",)),
    )
    data = []
    for row in _unfold(rows):
        if address := re.fullmatch(r"Management address \((.+?)\): (\S+)", row):
            if not populated(address[2]):
                continue
            values = entry.setdefault("management_addresses", {}).setdefault(
                address[1], []
            )
            if address[2] in values:
                raise ValueError(f"Duplicate address: {row}")
            values.append(address[2])
        else:
            data.append(row)
    for key, value in fields(data, _TLVS, numbers=_NUMBERS).items():
        if key in _LISTS:
            cast(dict, entry)[key] = re.split(r",\s*", str(value))
        elif isinstance(value, str):
            text = value.removeprefix('"').removesuffix('"')
            if populated(text):
                cast(dict, entry)[key] = text
        else:
            cast(dict, entry)[key] = value
    return entry


@register(OS.BROCADE_NETIRON, "show lldp neighbors detail")
class ShowLldpNeighborsDetailParser(
    BaseParser[ShowLldpNeighborsDetailResult, "ShowLldpNeighborsDetailResultWithNulls"]
):
    """Parse 'show lldp neighbors detail'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> ShowLldpNeighborsDetailResult:
        """Parse the output of 'show lldp neighbors detail'."""
        rows = lines(output, cls.command)
        count = match(
            rf"Total number of LLDP neighbors on all ports: (\d+|{MISSING})", rows[0]
        )
        result = ShowLldpNeighborsDetailResult(neighbors={})
        if populated(count[1]):
            result["total_neighbors"] = int(count[1])
        for local, data in blocks(rows[1:], r"Local port: (\d+/\d+)"):
            neighbors = result["neighbors"].setdefault(port(local[1]), {})
            for label, tlvs in blocks(data, r"Neighbor: (\S+), TTL (\S+) seconds"):
                insert(neighbors, label[1], _neighbor(label, tlvs), label[0])
        return result
