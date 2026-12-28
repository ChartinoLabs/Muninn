"""Parse IOS-XE 'show bgp l2vpn evpn summary' output."""

import re
from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_ip_bgp_summary import (
    _NEIGHBOR_LINE_RE,
    ShowIpBgpSummaryResult,
    _parse_address_family,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_bgp_l2vpn_evpn_summary import (
        ShowIpBgpSummaryResultWithNulls,
    )


@register(OS.CISCO_IOSXE, "show bgp l2vpn evpn all summary")
@register(OS.CISCO_IOSXE, "show ip bgp l2vpn evpn all summary")
@register(OS.CISCO_IOSXE, "show bgp l2vpn evpn summary")
class ShowBgpL2vpnEvpnSummaryParser(
    BaseParser[ShowIpBgpSummaryResult, "ShowIpBgpSummaryResultWithNulls"]
):
    """Parse the L2VPN EVPN address family."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowIpBgpSummaryResult:
        """Read the single address family without an explicit section heading."""
        lines = [line.strip() for line in output.splitlines()]
        family = "L2VPN EVPN"
        entry = _parse_address_family(lines, family)
        if not entry:
            raise ValueError("Missing BGP summary")
        seen: set[str] = set()
        for line in lines:
            if address := re.match(rf"{IPV4_ADDRESS}(?=\s|$)", line):
                row = _NEIGHBOR_LINE_RE.match(line)
                if address[0] in seen or not row or re.match(r"\d+\s", row[10]):
                    raise ValueError(f"Invalid or repeated BGP neighbor: {line}")
                seen.add(address[0])
        return {"address_families": {family: entry}}
