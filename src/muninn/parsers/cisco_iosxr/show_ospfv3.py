"""IOS-XR show ospfv3."""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._ospf_process import Processes, parse_processes

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ospfv3 import ProcessesWithNulls


@register(
    OS.CISCO_IOSXR,
    r"show ospfv3(?: (?P<process_id>(?!(?:database|interface|neighbor"
    r"|summary|vrf|virtual-links|sham-links)$)\S+))?(?: vrf (?P<vrf>\S+))?",
    doc_template="show ospfv3 [<process-id>] [vrf <vrf>]",
)
class ShowOspfv3Parser(BaseParser[Processes, "ProcessesWithNulls"]):
    """Parse show ospfv3 output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> Processes:
        """Return records grouped by routing instance."""
        return parse_processes(output)
