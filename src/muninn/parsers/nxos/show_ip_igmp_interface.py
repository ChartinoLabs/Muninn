"""Parse 'show ip igmp interface' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._multicast import insert, number, present
from muninn.parsers.nxos._multicast_interface import (
    MembershipInterface,
    interfaces,
    membership_blocks,
    parameters,
)
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_igmp_interface import (
        ShowIpIgmpInterfaceResultWithNulls,
    )


class InterfaceEntry(MembershipInterface, total=False):
    """IGMP interface settings and statistics."""

    ip_address: str
    ip_subnet: str


class VrfEntry(TypedDict):
    """Interfaces and printed count for one VRF."""

    count: NotRequired[int]
    interfaces: dict[InterfaceName, InterfaceEntry]


class ShowIpIgmpInterfaceResult(TypedDict):
    """IGMP interfaces by VRF."""

    vrfs: dict[VrfName, VrfEntry]


_EXTRA = (
    re.compile(r"IP address: (?P<ip_address>\S+), IP subnet: (?P<ip_subnet>\S+)"),
)


@register(
    OS.CISCO_NXOS,
    r"show ip igmp interface(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show ip igmp interface [vrf <vrf>]",
)
class ShowIpIgmpInterfaceParser(
    BaseParser[ShowIpIgmpInterfaceResult, "ShowIpIgmpInterfaceResultWithNulls"]
):
    """Parse 'show ip igmp interface' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpInterfaceResult:
        """Parse 'show ip igmp interface' output."""
        vrfs: dict[str, VrfEntry] = {}
        for header, rows in membership_blocks(output, "IGMP"):
            vrf: VrfEntry = {"interfaces": {}}
            if present(header[2]):
                vrf["count"] = number(header[2], header[0])
            insert(vrfs, header[1], vrf, header[0])
            for name, entry, body in interfaces(rows):
                parameters(entry, body, "IGMP", _EXTRA)
                insert(vrf["interfaces"], name, cast(InterfaceEntry, entry), name)
        if not vrfs:
            raise ValueError("No IGMP interface sections")
        return {"vrfs": vrfs}
