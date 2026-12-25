"""Parse IOS-XE show ipv6 dhcp output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._dhcp import cli_lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_dhcp import ShowIpv6DhcpResultWithNulls


class ShowIpv6DhcpResult(TypedDict):
    """Local DHCPv6 unique identifier."""

    duid: str


@register(OS.CISCO_IOSXE, "show ipv6 dhcp")
class ShowIpv6DhcpParser(BaseParser[ShowIpv6DhcpResult, "ShowIpv6DhcpResultWithNulls"]):
    """Parse show ipv6 dhcp."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6DhcpResult:
        """Extract the DUID, allowing the command echo."""
        match = re.fullmatch(
            r"This device's DHCPv6 unique identifier\(DUID\):"
            r"\s*([\da-fA-F]+)",
            "\n".join(cli_lines(output, cls.command)).strip(),
        )
        if not match:
            raise ValueError(f"Invalid DHCPv6 identifier: {output.strip()}")
        return ShowIpv6DhcpResult(duid=match[1])
