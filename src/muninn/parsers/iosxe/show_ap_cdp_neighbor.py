"""Parse show ap cdp neighbor on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, NUMBER, is_unset
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import IP_ADDRESS, Lines
from muninn.parsers.iosxe._wireless import (
    ApName,
    heading,
    read_count,
)
from muninn.registry import register
from muninn.schema import DeviceId, PortId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ap_cdp_neighbor import ShowApCdpNeighborResultWithNulls


class Neighbor(TypedDict):
    """Neighbor address information for one AP link."""

    ap_ip: NotRequired[str]
    neighbor_ip_count: NotRequired[int]
    neighbor_ips: NotRequired[list[str]]


class ShowApCdpNeighborResult(TypedDict):
    """Neighbors by AP name, neighbor name, and remote port."""

    number_of_neighbors: NotRequired[int]
    neighbors: dict[ApName, dict[DeviceId, dict[PortId, Neighbor]]]


_COLUMNS = "AP Name AP IP Neighbor Name "
_INLINE = _COLUMNS + "Neighbor IP Neighbor Port"
_BLOCK = _COLUMNS + "Neighbor Port"
_ROW = rf"(\S+)\s+({IP_ADDRESS}|{MISSING})\s+(\S+)\s+"
_INLINE_IP = rf"({IP_ADDRESS}|{MISSING})\s+"


def _neighbor(lines: Lines, row: re.Match[str], inline: bool) -> Neighbor:
    entry = Neighbor()
    if not is_unset(row[2]):
        entry["ap_ip"] = row[2]
    if inline:
        if not is_unset(row[4]):
            entry["neighbor_ips"] = [row[4]]
    elif total := lines.take(rf"Neighbor IP Count:\s*({NUMBER})"):
        addresses = []
        while address := lines.take(IP_ADDRESS):
            addresses.append(address[0])
        if total[1].isdecimal():
            entry["neighbor_ip_count"] = int(total[1])
            if len(addresses) != entry["neighbor_ip_count"]:
                raise ValueError(
                    f"Invalid address block: {total[0]}, "
                    f"got {lines.next_line or addresses}"
                )
        if addresses or total[1] == "0":
            entry["neighbor_ips"] = addresses
    return entry


@register(OS.CISCO_IOS, "show ap cdp neighbors")
@register(OS.CISCO_IOSXE, "show ap cdp neighbor")
class ShowApCdpNeighborParser(
    BaseParser[ShowApCdpNeighborResult, "ShowApCdpNeighborResultWithNulls"]
):
    """Parse show ap cdp neighbor."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.WIRELESS, ParserTag.CDP}
    )

    @classmethod
    def parse(cls, output: str) -> ShowApCdpNeighborResult:
        """Read the CLI output."""
        lines = Lines(output, r"show ap cdp neighbors?")
        count = read_count(lines, "Number of neighbors")
        inline = heading(lines, _INLINE, _BLOCK) == _INLINE
        neighbors: dict[str, dict[str, dict[str, Neighbor]]] = {}
        while lines.next_line:
            row = lines.expect(_ROW + (_INLINE_IP if inline else "") + r"(?P<port>\S+)")
            if any(is_unset(row[key]) for key in (1, 3, "port")):
                raise ValueError(f"Missing AP, neighbor, or port: {row[0]}")
            port = canonical_interface_name(
                row["port"], os=OS.CISCO_IOS if inline else OS.CISCO_IOSXE
            )
            ports = neighbors.setdefault(row[1], {}).setdefault(row[3], {})
            add(ports, port, _neighbor(lines, row, inline), row[0])
        if not neighbors and count:
            raise ValueError("Missing AP neighbors")
        result = ShowApCdpNeighborResult(neighbors=neighbors)
        if count is not None:
            result["number_of_neighbors"] = count
        return result
