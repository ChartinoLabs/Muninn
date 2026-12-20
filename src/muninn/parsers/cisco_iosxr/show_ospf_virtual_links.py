"""IOS-XR show ospf virtual-links."""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._ospf_links import Links, parse_links
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ospf_virtual_links import LinksWithNulls


@register(
    OS.CISCO_IOSXR,
    r"show ospf(?: (?P<process_id>\S+))?(?: vrf (?P<vrf>\S+))? virtual-links",
    doc_template="show ospf [<process-id>] [vrf <vrf>] virtual-links",
)
class ShowOspfVirtualLinksParser(BaseParser[Links, "LinksWithNulls"]):
    """Parse show ospf virtual-links output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> Links:
        """Return records grouped by routing instance."""
        return parse_links(output, "Virtual")
