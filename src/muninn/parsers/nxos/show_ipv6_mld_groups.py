"""Parse 'show ipv6 mld groups' on NX-OS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._membership import MembershipVrf, memberships
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ipv6_mld_groups import ShowIpv6MldGroupsResultWithNulls


class ShowIpv6MldGroupsResult(TypedDict):
    """Connected MLD groups by VRF."""

    vrfs: dict[VrfName, MembershipVrf]


@register(
    OS.CISCO_NXOS,
    r"show ipv6 mld groups(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show ipv6 mld groups [vrf <vrf>]",
)
class ShowIpv6MldGroupsParser(
    BaseParser[ShowIpv6MldGroupsResult, "ShowIpv6MldGroupsResultWithNulls"]
):
    """Parse 'show ipv6 mld groups' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6MldGroupsResult:
        """Parse 'show ipv6 mld groups' output."""
        return {"vrfs": memberships(output, "MLD")}
