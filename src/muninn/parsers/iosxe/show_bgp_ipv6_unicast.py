"""Parser for 'show bgp ipv6 unicast' command on IOS-XE.

The table is one address-family section of 'show bgp all' without its
'For address family' line, so the parsing logic is reused.
"""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe.show_bgp_all import ShowBgpAllParser, ShowBgpAllResult
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_bgp_ipv6_unicast import ShowBgpAllResultWithNulls


@register(OS.CISCO_IOSXE, "show bgp ipv6")
@register(OS.CISCO_IOSXE, "show bgp ipv6 unicast")
class ShowBgpIpv6UnicastParser(
    BaseParser[ShowBgpAllResult, "ShowBgpAllResultWithNulls"]
):
    """Parser for 'show bgp ipv6 unicast' command on IOS-XE.

    Example output:
        BGP table version is 7, local router ID is 192.0.2.1
             Network          Next Hop            Metric LocPrf Weight Path
         *>   2001:DB8:A1::/64 ::                       0         32768 i
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpAllResult:
        """Parse 'show bgp ipv6 unicast' output.

        Args:
            output: Raw CLI output from 'show bgp ipv6 unicast' command.

        Returns:
            Parsed routes under the 'IPv6 Unicast' address family.

        Raises:
            ValueError: If the output holds no BGP table.
        """
        section = f"For address family: IPv6 Unicast\n{output}"
        return ShowBgpAllParser.parse(section)
