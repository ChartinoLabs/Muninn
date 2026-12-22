"""Parse IOS-XR `show igmp interface`."""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._membership import MembershipResult as Result, membership

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_igmp_interface import MembershipResultWithNulls


@register(
    OS.CISCO_IOSXR,
    r"show igmp(?: vrf (?P<vrf_name>\S+))? interface(?: (?P<interface>\S+))?",
    doc_template="show igmp [vrf <vrf-name>] interface [<interface>]",
)
class ShowIgmpInterfaceParser(BaseParser[Result, "MembershipResultWithNulls"]):
    """Parse show igmp interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Extract igmp interface data."""
        return membership(output, "IGMP")
