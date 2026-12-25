"""Parse IOS-XE 'show l2vpn evpn mac ip detail' output."""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe.show_l2vpn_evpn_mac_detail import (
    EvpnDetailTable,
    parse_details,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_mac_ip_detail import (
        EvpnDetailTableWithNulls,
    )


@register(OS.CISCO_IOSXE, "show l2vpn evpn mac ip detail")
class ShowL2vpnEvpnMacIpDetailParser(
    BaseParser[EvpnDetailTable, "EvpnDetailTableWithNulls"]
):
    """Parse EVPN IP advertisement details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MAC, ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> EvpnDetailTable:
        """Read IP addresses and their MAC bindings."""
        return parse_details(output, "IP")
