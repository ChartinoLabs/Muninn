"""IOS-XR show ospf."""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._ospf_process import Processes, parse_processes

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ospf import ProcessesWithNulls


@register(
    OS.CISCO_IOSXR,
    r"show ospf(?: (?P<process_id>(?!(?:database|interface|neighbor|summary"
    r"|vrf|virtual-links|sham-links)$)\S+))?(?: vrf (?P<vrf>\S+))?",
    doc_template="show ospf [<process-id>] [vrf <vrf>]",
)
class ShowOspfParser(BaseParser[Processes, "ProcessesWithNulls"]):
    """Parse show ospf output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> Processes:
        """Return records grouped by routing instance."""
        return parse_processes(output)
