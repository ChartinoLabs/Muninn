"""Parse an IOS-XE IPv4 CEF exact route."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_cef_exact_route import (
        ShowIpCefExactRouteResultWithNulls,
    )


class ShowIpCefExactRouteResult(TypedDict):
    """Source and destination lookup with its outgoing adjacency."""

    source: str
    destination: str
    protocol: str
    interface: str
    address: NotRequired[str]


@register(
    OS.CISCO_IOSXE,
    rf"show ip cef exact-route (?P<source>{IPV4_ADDRESS}) "
    rf"(?P<destination>{IPV4_ADDRESS})",
    doc_template="show ip cef exact-route <source> <destination>",
)
class ShowIpCefExactRouteParser(
    BaseParser[ShowIpCefExactRouteResult, "ShowIpCefExactRouteResultWithNulls"]
):
    """Parse an IOS-XE IPv4 CEF exact route."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpCefExactRouteResult:
        """Read the lookup pair and adjacency."""
        match = re.fullmatch(
            rf"({IPV4_ADDRESS})\s+->\s+({IPV4_ADDRESS})\s+=>\s*(\S+) adj out of "
            rf"({INTERFACE_NAME})(?:, addr ({IPV4_ADDRESS}))?",
            command_body(
                output, rf"show ip cef exact-route {IPV4_ADDRESS} {IPV4_ADDRESS}"
            ).strip(),
        )
        if not match:
            raise ValueError(f"Invalid exact route: {output}")
        result: ShowIpCefExactRouteResult = {
            "source": match[1],
            "destination": match[2],
            "protocol": match[3],
            "interface": canonical_interface_name(match[4], os=OS.CISCO_IOSXE),
        }
        if match[5]:
            result["address"] = match[5]
        return result
