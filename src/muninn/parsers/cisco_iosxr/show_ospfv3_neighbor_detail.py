"""IOS-XR show ospfv3 neighbor detail."""

from typing import ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._ospf_detail import Neighbors, parse_neighbors


@register(
    OS.CISCO_IOSXR,
    r"show ospfv3(?: (?P<process_id>\S+))?(?: vrf (?P<vrf>\S+))? neighbor detail",
    doc_template="show ospfv3 [<process-id>] [vrf <vrf>] neighbor detail",
)
class ShowOspfv3NeighborDetailParser(BaseParser[Neighbors]):
    """Parse show ospfv3 neighbor detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> Neighbors:
        """Return records grouped by routing instance."""
        return parse_neighbors(output)
