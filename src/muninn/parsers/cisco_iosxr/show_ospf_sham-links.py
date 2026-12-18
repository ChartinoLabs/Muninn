"""IOS-XR show ospf sham-links."""

from typing import ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._ospf_links import Links, parse_links
from muninn.registry import register
from muninn.tags import ParserTag


@register(
    OS.CISCO_IOSXR,
    r"show ospf(?: (?P<process_id>\S+))?(?: vrf (?P<vrf>\S+))? sham-links",
    doc_template="show ospf [<process-id>] [vrf <vrf>] sham-links",
)
class ShowOspfShamLinksParser(BaseParser[Links]):
    """Parse show ospf sham-links output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> Links:
        """Return records grouped by routing instance."""
        return parse_links(output, "Sham")
