"""Parse Aruba AOS-CX 'show interface mgmt' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.aruba_aoscx._aoscx_fields import fields, lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_aoscx.show_interface_mgmt import (
        ShowInterfaceMgmtResultWithNulls,
    )


class ShowInterfaceMgmtResult(TypedDict, total=False):
    """Management interface state and addressing."""

    address_mode: str
    admin_state: str
    link_state: str
    mac_address: str
    ipv4_address_subnet_mask: str
    default_gateway_ipv4: str
    ipv6_address_prefix: str
    ipv6_link_local_address_prefix: str
    default_gateway_ipv6: str
    primary_nameserver: str
    secondary_nameserver: str
    tertiary_nameserver: str


_LABELS = {
    "Address Mode": "address_mode",
    "Admin State": "admin_state",
    "Link State": "link_state",
    "Mac Address": "mac_address",
    "IPv4 address/subnet-mask": "ipv4_address_subnet_mask",
    "Default gateway IPv4": "default_gateway_ipv4",
    "IPv6 address/prefix": "ipv6_address_prefix",
    "IPv6 link local address/prefix": "ipv6_link_local_address_prefix",
    "Default gateway IPv6": "default_gateway_ipv6",
    "Primary Nameserver": "primary_nameserver",
    "Secondary Nameserver": "secondary_nameserver",
    "Tertiary Nameserver": "tertiary_nameserver",
}


@register(OS.ARUBA_AOSCX, "show interface mgmt")
class ShowInterfaceMgmtParser(
    BaseParser[ShowInterfaceMgmtResult, "ShowInterfaceMgmtResultWithNulls"]
):
    """Parse 'show interface mgmt'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceMgmtResult:
        """Read the management port state, addresses, and nameservers."""
        data = fields(lines(output, cls.command), _LABELS)
        if not data:
            raise ValueError("Missing management interface data")
        return cast(ShowInterfaceMgmtResult, data)
