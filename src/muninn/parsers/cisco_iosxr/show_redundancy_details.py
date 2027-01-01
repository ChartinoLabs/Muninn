"""Parse IOS-XR redundancy roles plus reload and switch-over history."""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr.show_redundancy import (
    RedundancyNode,
    ReloadHistory,
    parse_redundancy_nodes,
)
from muninn.registry import register
from muninn.schema import NodeLocation
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_redundancy_details import (
        ShowRedundancyDetailsResultWithNulls,
    )


class ShowRedundancyDetailsResult(ReloadHistory):
    """Redundancy nodes with the reported reload history at the top level."""

    nodes: dict[NodeLocation, RedundancyNode]


@register(OS.CISCO_IOSXR, "show redundancy details")
class ShowRedundancyDetailsParser(
    BaseParser[ShowRedundancyDetailsResult, "ShowRedundancyDetailsResultWithNulls"]
):
    """Read the same node sections as show redundancy."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.REDUNDANCY})

    @classmethod
    def parse(cls, output: str) -> ShowRedundancyDetailsResult:
        """Parse roles, event times, the switch-over count and reload reasons."""
        result = ShowRedundancyDetailsResult(nodes={})
        result["nodes"] = parse_redundancy_nodes(output, history=result)
        return result
