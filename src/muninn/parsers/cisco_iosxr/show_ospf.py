"""IOS-XR show ospf."""

from typing import ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._ospf_process import Processes, parse_processes


@register(
    OS.CISCO_IOSXR,
    r"show ospf(?: (?P<process_id>(?!(?:database|interface|neighbor|summary"
    r"|vrf|virtual-links|sham-links)$)\S+))?(?: vrf (?P<vrf>\S+))?",
    doc_template="show ospf [<process-id>] [vrf <vrf>]",
)
class ShowOspfParser(BaseParser[Processes]):
    """Parse show ospf output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> Processes:
        """Return records grouped by routing instance."""
        return parse_processes(output)
