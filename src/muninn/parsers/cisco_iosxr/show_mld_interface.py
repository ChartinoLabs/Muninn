"""Parse IOS-XR `show mld interface`."""

from typing import ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._membership import MembershipResult as Result, membership


@register(
    OS.CISCO_IOSXR,
    r"show mld(?: vrf (?P<vrf_name>\S+))? interface(?: (?P<interface>\S+))?",
    doc_template="show mld [vrf <vrf-name>] interface [<interface>]",
)
class ShowMldInterfaceParser(BaseParser[Result]):
    """Parse show mld interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Extract mld interface data."""
        return membership(output, "MLD")
