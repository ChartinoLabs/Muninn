"""Parser for 'show bgp ipv6 unicast summary' command on IOS-XE.

The output is one address-family section of 'show bgp all summary' without its
'For address family' line, so the parsing logic is reused.
"""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_ip_bgp_summary import ShowIpBgpSummaryResult
from muninn.parsers.iosxe.show_bgp_all_summary import ShowBgpAllSummaryParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_bgp_ipv6_unicast_summary import (
        ShowIpBgpSummaryResultWithNulls,
    )


@register(OS.CISCO_IOSXE, "show bgp ipv6 unicast summary")
class ShowBgpIpv6UnicastSummaryParser(
    BaseParser[ShowIpBgpSummaryResult, "ShowIpBgpSummaryResultWithNulls"]
):
    """Parser for 'show bgp ipv6 unicast summary' command on IOS-XE.

    Example output:
        BGP router identifier 192.0.2.1, local AS number 65001
        BGP table version is 7, main routing table version 7
        ...
        Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ ...
        2001:DB8::2     4        65002       6       8        7    0    0 ...
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpBgpSummaryResult:
        """Parse 'show bgp ipv6 unicast summary' output.

        Args:
            output: Raw CLI output from 'show bgp ipv6 unicast summary' command.

        Returns:
            Parsed neighbors under the 'IPv6 Unicast' address family.
        """
        section = f"For address family: IPv6 Unicast\n{output}"
        return ShowBgpAllSummaryParser.parse(section)
