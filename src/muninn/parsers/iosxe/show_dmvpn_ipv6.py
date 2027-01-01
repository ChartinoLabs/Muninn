"""Parse IOS-XE show dmvpn ipv6 output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName
from muninn.tags import ParserTag

from ._dmvpn import (
    NbmaAddress as NbmaAddress,
    Peer as Peer,
    Target as Target,
    Tunnel,
    ipv6_tunnel,
    summary_sections,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_dmvpn_ipv6 import ShowDmvpnIpv6ResultWithNulls


class ShowDmvpnIpv6Result(TypedDict):
    """Tunnel peers by interface and NHRP address family."""

    interfaces: dict[InterfaceName, dict[AddressFamily, Tunnel]]


@register(
    OS.CISCO_IOSXE,
    rf"show dmvpn ipv6 interface (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show dmvpn ipv6 interface <interface>",
)
@register(OS.CISCO_IOSXE, "show dmvpn ipv6")
class ShowDmvpnIpv6Parser(
    BaseParser[ShowDmvpnIpv6Result, "ShowDmvpnIpv6ResultWithNulls"]
):
    """Parse IPv6 DMVPN peer blocks."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowDmvpnIpv6Result:
        """Parse show dmvpn ipv6 output."""
        result = ShowDmvpnIpv6Result(interfaces={})
        for name, family, rows in summary_sections(output):
            result["interfaces"].setdefault(name, {})[family] = ipv6_tunnel(rows)
        if not result["interfaces"]:
            raise ValueError("Missing DMVPN interfaces")
        return result
