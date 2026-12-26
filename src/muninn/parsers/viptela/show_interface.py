"""Parse interface status on Viptela OS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._sdwan import insert, read_cells, read_row
from muninn.parsers.iosxe._sdwan_tables import table
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from .show_ip_route import VpnId

if TYPE_CHECKING:
    from muninn.nulls.viptela.show_interface import ShowInterfaceResultWithNulls


class InterfaceEntry(TypedDict):
    """Operational state and packet counters for an address family."""

    ip_address: NotRequired[str]
    admin_status: str
    oper_status: str
    tracker_status: NotRequired[str]
    encap_type: NotRequired[str]
    port_type: NotRequired[str]
    mtu: NotRequired[int]
    hwaddr: NotRequired[str]
    speed_mbps: NotRequired[int]
    duplex: NotRequired[str]
    tcp_mss_adjust: NotRequired[int]
    uptime: NotRequired[str]
    rx_packets: NotRequired[int]
    tx_packets: NotRequired[int]


class ShowInterfaceResult(TypedDict):
    """Interfaces grouped by VPN, name, and address family."""

    vpns: dict[VpnId, dict[InterfaceName, dict[AddressFamily, InterfaceEntry]]]


_FIELDS = {
    "ip_address": "token",
    "admin_status": "token",
    "oper_status": "token",
    "tracker_status": "token",
    "encap_type": "token",
    "port_type": "token",
    "mtu": "number",
    "hwaddr": "token",
    "speed_mbps": "number",
    "duplex": "token",
    "tcp_mss_adjust": "number",
    "uptime": "token",
    "rx_packets": "number",
    "tx_packets": "number",
}


@register(OS.CISCO_VIPTELA, "show interface")
class ShowInterfaceParser(
    BaseParser[ShowInterfaceResult, "ShowInterfaceResultWithNulls"]
):
    """Parse the interface table, including partially populated down interfaces."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceResult:
        """Read one row per address family."""
        header, rows = table(
            output,
            "VPN INTERFACE TYPE IP ADDRESS STATUS STATUS STATUS TYPE "
            "PORT TYPE MTU HWADDR MBPS DUPLEX ADJUST UPTIME PACKETS PACKETS",
        )
        result = ShowInterfaceResult(vpns={})
        while rows:
            if len(rows[0].split()) == 2 and len(rows) > 1 and rows[1].startswith(" "):
                prefix = rows.popleft()
                rows[0] = prefix + " " + rows[0].strip()
            rows[0] = rows[0].strip()
            row = read_row(rows, r"(\d+)\s+(\S+)\s+(\S+)\s+(?P<cells>.+)")
            name = canonical_interface_name(row[2], os=OS.CISCO_VIPTELA)
            families = result["vpns"].setdefault(row[1], {}).setdefault(name, {})
            fields = read_cells(row, header.strip(), _FIELDS)
            if not {"admin_status", "oper_status"} <= fields.keys():
                raise ValueError(f"Missing interface status: {row[0]}")
            insert(families, row[3], cast(InterfaceEntry, fields), row[0])
        return result
