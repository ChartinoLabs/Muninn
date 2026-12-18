"""IOS-XR show ospf neighbor detail."""

from typing import ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

from ._ospf_detail import Neighbors, parse_neighbors


@register(
    OS.CISCO_IOSXR,
    r"show ospf(?: (?P<process_id>\S+))?(?: vrf (?P<vrf>\S+))? neighbor "
    rf"(?P<interface>{INTERFACE_NAME}) detail",
    doc_template="show ospf [<process-id>] [vrf <vrf>] neighbor <interface> detail",
)
@register(
    OS.CISCO_IOSXR,
    r"show ospf(?: (?P<process_id>\S+))?(?: vrf (?P<vrf>\S+))? neighbor"
    rf"(?: (?P<neighbor>{IPV4_ADDRESS}))? detail(?: (?P<interface>{INTERFACE_NAME}))?",
    doc_template="show ospf [<process-id>] [vrf <vrf>] neighbor [<neighbor>]"
    " detail [<interface>]",
)
class ShowOspfNeighborDetailParser(BaseParser[Neighbors]):
    """Parse show ospf neighbor detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> Neighbors:
        """Return records grouped by routing instance."""
        return parse_neighbors(output)
