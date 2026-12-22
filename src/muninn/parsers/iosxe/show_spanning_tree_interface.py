"""Parse the IOS-XE interface view of MST and PVST."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_spanning_tree import InterfaceEntry, parse_interfaces
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_spanning_tree_interface import (
        ShowSpanningTreeInterfaceResultWithNulls,
    )

InstanceName = Annotated[
    str, SchemaDoc("Spanning tree instance name including the VLAN or MST prefix.")
]


class ShowSpanningTreeInterfaceResult(TypedDict):
    """Each row describes the requested port in one tree."""

    instances: dict[InstanceName, InterfaceEntry]


@register(OS.CISCO_IOSXE, r"show spanning-tree interface (?P<interface>\S+)")
class ShowSpanningTreeInterfaceParser(
    BaseParser[
        ShowSpanningTreeInterfaceResult, "ShowSpanningTreeInterfaceResultWithNulls"
    ]
):
    """The instance column replaces the port column in the regular table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.STP})

    @classmethod
    def parse(cls, output: str) -> ShowSpanningTreeInterfaceResult:
        """Use the same role and state normalization as show spanning-tree."""
        instances = parse_interfaces(
            [
                line
                for line in output.splitlines()
                if re.match(r"^(MST|VLAN)\d+\s", line)
            ]
        )
        if not instances:
            msg = "No spanning-tree interface rows"
            raise ValueError(msg)
        return {"instances": instances}
