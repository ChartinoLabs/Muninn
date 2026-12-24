"""Parse IOS-XE 'show l2vpn evpn mac ip' output."""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe.show_l2vpn_evpn_mac import EvpnTable, parse_evpn_table
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_mac_ip import EvpnTableWithNulls


@register(OS.CISCO_IOSXE, r"show l2vpn evpn mac ip vlan (?P<vlan>\d+)")
@register(OS.CISCO_IOSXE, r"show l2vpn evpn mac ip evi (?P<evi>\d+)")
@register(
    OS.CISCO_IOSXE, r"show l2vpn evpn mac ip bridge-domain (?P<bridge_domain>\d+)"
)
@register(OS.CISCO_IOSXE, "show l2vpn evpn mac ip")
class ShowL2vpnEvpnMacIpParser(BaseParser[EvpnTable, "EvpnTableWithNulls"]):
    """Parse EVPN IP advertisements."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MAC, ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> EvpnTable:
        """Read the IP to MAC bindings."""
        return parse_evpn_table(output, address_type="IP")
