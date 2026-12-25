"""Parse IOS-XE 'show l2vpn evpn default-gateway summary' output."""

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
    from muninn.nulls.iosxe.show_l2vpn_evpn_default_gateway_summary import (
        EvpnAddressSummaryWithNulls,
    )


@register(
    OS.CISCO_IOSXE,
    r"show l2vpn evpn default-gateway (?:evi (?P<evi>\d+)"
    r"|bridge-domain (?P<bridge_domain>\d+)|vlan (?P<vlan>\d+)) summary",
    doc_template=(
        "show l2vpn evpn default-gateway "
        "(evi <evi> | bridge-domain <bridge-domain> | vlan <vlan>) summary"
    ),
)
@register(OS.CISCO_IOSXE, "show l2vpn evpn default-gateway summary")
class ShowL2vpnEvpnDefaultGatewaySummaryParser(
    BaseParser[EvpnAddressSummary, "EvpnAddressSummaryWithNulls"]
):
    """Parse default gateway counts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.MAC})

    @classmethod
    def parse(cls, output: str) -> EvpnAddressSummary:
        """Read default gateway counts."""
        return parse_summary(output, "DG")
