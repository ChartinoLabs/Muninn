"""Parse IOS-XE show ipv6 cef exact-route output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._dhcp import IPV6
from muninn.parsers.iosxe._fhs import MISSING, present, report_lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_cef_exact_route import (
        ShowIpv6CefExactRouteResultWithNulls,
    )


class ShowIpv6CefExactRouteResult(TypedDict):
    """Source, destination and outgoing CEF adjacency."""

    source: str
    destination: str
    adjacency_type: str
    interface: str
    address: NotRequired[str]


_COMMAND = rf"show ipv6 cef exact-route (?P<source>{IPV6}) (?P<destination>{IPV6})"


@register(
    OS.CISCO_IOSXE,
    _COMMAND,
    doc_template="show ipv6 cef exact-route <source> <destination>",
)
class ShowIpv6CefExactRouteParser(
    BaseParser[ShowIpv6CefExactRouteResult, "ShowIpv6CefExactRouteResultWithNulls"]
):
    """Parse show ipv6 cef exact-route."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6CefExactRouteResult:
        """Read the CLI output."""
        lines = report_lines(output, _COMMAND)
        row = lines.expect(
            rf"({IPV6}) -> ({IPV6}) =>\s*(\S+) "
            rf"adj out of ({INTERFACE_NAME})(?:, addr ({IPV6}|{MISSING}))?"
        )
        lines.finish()
        entry = ShowIpv6CefExactRouteResult(
            source=row[1],
            destination=row[2],
            adjacency_type=row[3],
            interface=canonical_interface_name(row[4], os=OS.CISCO_IOSXE),
        )
        if present(row[5]):
            entry["address"] = row[5]
        return entry
