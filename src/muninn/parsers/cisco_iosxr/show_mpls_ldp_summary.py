"""IOS XR LDP summary."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mpls_ldp_summary import LdpSummaryWithNulls


class LdpSummary(TypedDict):
    """Configured LDP scope."""

    address_families: list[str]
    configured_interfaces: int


@register(OS.CISCO_IOSXR, "show mpls ldp summary")
class ShowMplsLdpSummaryParser(BaseParser[LdpSummary, "LdpSummaryWithNulls"]):
    """Read configured scope independently of dynamic binding totals."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> LdpSummary:
        """Parse the AFI set and configured interface count."""
        families = re.search(r"AFIs\s*:[ \t]*(.*)", output)
        interfaces = re.search(r"Interfaces\s*:\s*(\d+) LDP configured", output)
        if not families or not interfaces:
            raise ValueError("Missing LDP scope")
        return {
            "address_families": families[1].replace(",", " ").split(),
            "configured_interfaces": int(interfaces[1]),
        }
