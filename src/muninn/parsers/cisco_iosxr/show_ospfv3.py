"""IOS-XR show ospfv3."""

from typing import ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._ospf_process import Processes, parse_processes


@register(
    OS.CISCO_IOSXR,
    r"show ospfv3(?: (?P<process_id>(?!(?:database|interface|neighbor"
    r"|summary|vrf|virtual-links|sham-links)$)\S+))?(?: vrf (?P<vrf>\S+))?",
    doc_template="show ospfv3 [<process-id>] [vrf <vrf>]",
)
class ShowOspfv3Parser(BaseParser[Processes]):
    """Parse show ospfv3 output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> Processes:
        """Return records grouped by routing instance."""
        return parse_processes(output)
