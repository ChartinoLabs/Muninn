"""IOS-XR show ospf database external."""

from typing import ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._ospf_lsa import Databases, parse_database


@register(
    OS.CISCO_IOSXR,
    r"show ospf(?: (?P<process_id>\S+))?(?: vrf (?P<vrf>\S+))? database external",
    doc_template="show ospf [<process-id>] [vrf <vrf>] database external",
)
class ShowOspfDatabaseExternalParser(BaseParser[Databases]):
    """Parse show ospf database external output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> Databases:
        """Return records grouped by routing instance."""
        return parse_database(output)
