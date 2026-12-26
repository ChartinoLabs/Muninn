"""Parse IOS-XE show ip dhcp snooping track server output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._security import PLACEHOLDER, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_dhcp_snooping_track_server import (
        ShowIpDhcpSnoopingTrackServerResultWithNulls,
    )


ServerAddress = Annotated[str, SchemaDoc("DHCP server IP address.")]


class Server(TypedDict, total=False):
    """Server tracked on a VLAN."""

    mac_address: str
    client_subnet: str
    subnet_mask: str
    relay_agent_address: str
    last_updated: str


class ShowIpDhcpSnoopingTrackServerResult(TypedDict):
    """Tracked DHCP servers by VLAN and server address."""

    vlans: dict[VlanId, dict[ServerAddress, Server]]


_HEADER = (
    "VLAN IP-Address MAC-Address Client-Subnet Subnet-Mask "
    "Relay-Agent-Address Last-Updated"
)
_ROW = re.compile(
    rf"(\d+)\s+({IPV4_ADDRESS})\s+({MAC_ADDRESS}|{PLACEHOLDER})"
    rf"\s+({IPV4_ADDRESS}|{PLACEHOLDER})\s+({IPV4_ADDRESS}|{PLACEHOLDER})"
    rf"\s+({IPV4_ADDRESS}|{PLACEHOLDER})"
    rf"(?:\s+(\S+\s+\d+ \d+ \d+:\d+:\d+|never|{PLACEHOLDER}))?"
)


def _server(row: re.Match[str]) -> Server:
    entry = Server()
    if has_value(row[3]):
        entry["mac_address"] = row[3]
    if has_value(row[4]):
        entry["client_subnet"] = row[4]
    if has_value(row[5]):
        entry["subnet_mask"] = row[5]
    if has_value(row[6]):
        entry["relay_agent_address"] = row[6]
    if row[7] and has_value(row[7]):
        entry["last_updated"] = row[7]
    return entry


@register(OS.CISCO_IOSXE, "show ip dhcp snooping track server")
class ShowIpDhcpSnoopingTrackServerParser(
    BaseParser[
        ShowIpDhcpSnoopingTrackServerResult,
        "ShowIpDhcpSnoopingTrackServerResultWithNulls",
    ]
):
    """Read DHCP snooping server tracking records."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.DHCP, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpDhcpSnoopingTrackServerResult:
        """Parse show ip dhcp snooping track server output."""
        lines = [
            line for line in cli_lines(output) if not SEPARATOR_DASH_RE.fullmatch(line)
        ]
        if not lines or " ".join(lines[0].split()) != _HEADER:
            raise ValueError("Missing tracked DHCP server header")
        result = ShowIpDhcpSnoopingTrackServerResult(vlans={})
        for line in lines[1:]:
            if not (match := _ROW.fullmatch(line)):
                raise ValueError(f"Invalid DHCP server: {line}")
            entry = _server(match)
            add(result["vlans"].setdefault(match[1], {}), match[2], entry, line)
        if not result["vlans"]:
            raise ValueError("Missing tracked DHCP servers")
        return result
