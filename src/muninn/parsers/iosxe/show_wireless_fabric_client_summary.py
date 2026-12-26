"""Parse show wireless fabric client summary on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, NUMBER
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import IP_ADDRESS, ClientMac, Lines
from muninn.parsers.iosxe._wireless import (
    CLIENT_HEADER,
    CLIENT_PREFIX,
    CLIENT_STATE,
    CLIENT_TYPE,
    client_row,
    fields,
    heading,
    read_count,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_fabric_client_summary import (
        ShowWirelessFabricClientSummaryResultWithNulls,
    )


class FabricClient(TypedDict, total=False):
    """Association and optional fabric forwarding information."""

    ap_name: str
    wlan: int
    type: str
    id: int
    state: str
    protocol: str
    method: str
    l2_vnid: int
    rloc_ip: str


class ShowWirelessFabricClientSummaryResult(TypedDict):
    """Fabric clients by MAC address."""

    number_of_fabric_clients: NotRequired[int]
    fabric_clients: dict[ClientMac, FabricClient]


_OLD = "MAC Address AP Name WLAN State Protocol Method"
_NEW = CLIENT_HEADER + " L2 VNID RLOC IP"
_SHORT = CLIENT_PREFIX + rf"(?P<wlan>{NUMBER})\s+" + CLIENT_STATE
_LONG = (
    CLIENT_PREFIX
    + CLIENT_TYPE
    + CLIENT_STATE
    + rf"\s+(?P<l2_vnid>{NUMBER})\s+(?P<rloc_ip>{IP_ADDRESS}|{MISSING})"
)


@register(OS.CISCO_IOSXE, "show wireless fabric client summary")
class ShowWirelessFabricClientSummaryParser(
    BaseParser[
        ShowWirelessFabricClientSummaryResult,
        "ShowWirelessFabricClientSummaryResultWithNulls",
    ]
):
    """Parse show wireless fabric client summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWirelessFabricClientSummaryResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        count = read_count(lines, "Number of Fabric Clients")
        columns = lines.next_line
        header = heading(lines, _OLD, _NEW)
        pattern = _SHORT if header == _OLD else _LONG
        clients: dict[str, FabricClient] = {}
        while lines.next_line:
            if lines.take("-{3,}"):
                continue
            row = client_row(pattern, lines.rows.popleft(), columns)
            entry = cast(FabricClient, fields(row, "wlan", "id", "l2_vnid"))
            add(clients, row[1], entry, row[0])
        if not clients and count:
            raise ValueError("Missing fabric clients")
        result = ShowWirelessFabricClientSummaryResult(fabric_clients=clients)
        if count is not None:
            result["number_of_fabric_clients"] = count
        return result
