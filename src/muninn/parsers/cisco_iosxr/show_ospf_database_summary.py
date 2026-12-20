"""IOS-XR show ospf database summary."""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._ospf_lsa import Databases, parse_database

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ospf_database_summary import DatabasesWithNulls


@register(
    OS.CISCO_IOSXR,
    r"show ospf(?: (?P<process_id>\S+))?(?: vrf (?P<vrf>\S+))? database summary",
    doc_template="show ospf [<process-id>] [vrf <vrf>] database summary",
)
class ShowOspfDatabaseSummaryParser(BaseParser[Databases, "DatabasesWithNulls"]):
    """Parse show ospf database summary output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> Databases:
        """Return records grouped by routing instance."""
        return parse_database(output)
