"""Parse 'show ipv6 mld interface' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._multicast import insert, number, present
from muninn.parsers.nxos._multicast_interface import (
    Ipv6Addresses,
    MembershipInterface,
    interfaces,
    membership_blocks,
    parameters,
)
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ipv6_mld_interface import (
        ShowIpv6MldInterfaceResultWithNulls,
    )


class InterfaceEntry(MembershipInterface, Ipv6Addresses, total=False):
    """MLD interface settings and statistics."""

    link_local_address: str
    link_local_status: str
    ipv6_link_local_address: str
    suppress_v2_gsq: str
    host_proxy: str


class VrfEntry(TypedDict):
    """Interfaces and printed count for one VRF."""

    count: NotRequired[int]
    interfaces: dict[InterfaceName, InterfaceEntry]


class ShowIpv6MldInterfaceResult(TypedDict):
    """MLD interfaces by VRF."""

    vrfs: dict[VrfName, VrfEntry]


_EXTRA = (
    re.compile(
        r"Link Local Address : (?P<link_local_address>\S+)\((?P<link_local_status>.+)\)"
    ),
    re.compile(r"IPv6 Link-local Address: (?P<ipv6_link_local_address>\S+)"),
    re.compile(r"MLD interface suppress v2-gsq: (?P<suppress_v2_gsq>\S+)"),
    re.compile(r"MLD Host Proxy: (?P<host_proxy>\S+)"),
)


@register(OS.CISCO_NXOS, "show ipv6 mld interface")
@register(OS.CISCO_NXOS, "show ipv6 mld interface vrf all")
class ShowIpv6MldInterfaceParser(
    BaseParser[ShowIpv6MldInterfaceResult, "ShowIpv6MldInterfaceResultWithNulls"]
):
    """Parse 'show ipv6 mld interface' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpv6MldInterfaceResult:
        """Parse 'show ipv6 mld interface' output."""
        vrfs: dict[str, VrfEntry] = {}
        for header, rows in membership_blocks(output, "MLD"):
            vrf: VrfEntry = {"interfaces": {}}
            if present(header[2]):
                vrf["count"] = number(header[2], header[0])
            insert(vrfs, header[1], vrf, header[0])
            for name, entry, body in interfaces(rows):
                parameters(entry, body, "MLD", _EXTRA)
                insert(vrf["interfaces"], name, cast(InterfaceEntry, entry), name)
        if not vrfs:
            raise ValueError("No MLD interface sections")
        return {"vrfs": vrfs}
