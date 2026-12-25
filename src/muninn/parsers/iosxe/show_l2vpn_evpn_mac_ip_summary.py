"""Parse IOS-XE 'show l2vpn evpn mac ip summary' output."""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe.show_l2vpn_evpn_mac_summary import (
    EvpnAddressSummary,
    parse_summary,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_mac_ip_summary import (
        EvpnAddressSummaryWithNulls,
    )


@register(
    OS.CISCO_IOSXE,
    r"show l2vpn evpn mac ip bridge-domain "
    r"(?P<bridge_domain>\d+) (?P<ip_type>local|remote|duplicate) summary",
    doc_template="show l2vpn evpn mac ip bridge-domain <bridge-domain> "
    "<ip-type> summary",
)
@register(
    OS.CISCO_IOSXE,
    r"show l2vpn evpn mac ip bridge-domain (?P<bridge_domain>\d+) summary",
    doc_template="show l2vpn evpn mac ip bridge-domain <bridge-domain> summary",
)
@register(
    OS.CISCO_IOSXE,
    r"show l2vpn evpn mac ip (?P<ip_type>local|remote|duplicate) summary",
    doc_template="show l2vpn evpn mac ip <ip-type> summary",
)
@register(OS.CISCO_IOSXE, "show l2vpn evpn mac ip summary")
class ShowL2vpnEvpnMacIpSummaryParser(
    BaseParser[EvpnAddressSummary, "EvpnAddressSummaryWithNulls"]
):
    """Parse IP address counts for EVPN MAC bindings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MAC, ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> EvpnAddressSummary:
        """Read the IP summary table."""
        return parse_summary(output, "IP")
