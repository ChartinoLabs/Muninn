"""Parse 'show ip igmp groups' on NX-OS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._membership import MembershipVrf, memberships
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_igmp_groups import ShowIpIgmpGroupsResultWithNulls


class ShowIpIgmpGroupsResult(TypedDict):
    """Connected IGMP groups by VRF."""

    vrfs: dict[VrfName, MembershipVrf]


@register(
    OS.CISCO_NXOS,
    r"show ip igmp groups(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show ip igmp groups [vrf <vrf>]",
)
class ShowIpIgmpGroupsParser(
    BaseParser[ShowIpIgmpGroupsResult, "ShowIpIgmpGroupsResultWithNulls"]
):
    """Parse 'show ip igmp groups' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpGroupsResult:
        """Parse 'show ip igmp groups' output."""
        return {"vrfs": memberships(output, "IGMP")}
