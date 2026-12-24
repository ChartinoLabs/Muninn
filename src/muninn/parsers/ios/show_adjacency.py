"""Parser for 'show adjacency' command on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_adjacency import ShowAdjacencyResultWithNulls

NextHop = Annotated[str, SchemaDoc("Next-hop address.")]


class AdjacencyEntry(TypedDict):
    """Schema for a single adjacency entry."""

    protocol: str
    reference_count: int
    incomplete: NotRequired[bool]


class ShowAdjacencyResult(TypedDict):
    """Schema for 'show adjacency' parsed output.

    Keyed by next-hop address, then interface name.
    """

    adjacencies: dict[NextHop, dict[InterfaceName, AdjacencyEntry]]


# Matches an adjacency table entry line:
# IP       GigabitEthernet0/0/0      10.180.14.15(13)
# IP       Tunnel0                   227.0.0.0(3) (incomplete)
_ENTRY_PATTERN = re.compile(
    r"^(?P<protocol>\S+)\s+"
    r"(?P<interface>\S+)\s+"
    r"(?P<address>\S+?)"
    r"\((?P<reference_count>\d+)\)"
    r"(?:\s+\((?P<flags>[^)]+)\))?"
    r"\s*$",
)


@register(OS.CISCO_IOS, "show adjacency")
@register(OS.CISCO_IOSXE, "show adjacency")
class ShowAdjacencyParser(
    BaseParser[ShowAdjacencyResult, "ShowAdjacencyResultWithNulls"]
):
    """Parser for 'show adjacency' command.

    Parses adjacency table entries showing protocol, interface, and
    next-hop address relationships.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowAdjacencyResult:
        """Parse 'show adjacency' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed adjacency entries keyed by address, then interface.

        Raises:
            ValueError: If no adjacency entries found.
        """
        adjacencies: dict[str, dict[str, AdjacencyEntry]] = {}

        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue

            match = _ENTRY_PATTERN.match(line)
            if not match:
                continue

            protocol = match.group("protocol")
            raw_interface = match.group("interface")
            address = match.group("address")
            flags = match.group("flags")

            interface = canonical_interface_name(raw_interface, os=OS.CISCO_IOS)

            entry: AdjacencyEntry = {
                "protocol": protocol,
                "reference_count": int(match.group("reference_count")),
            }

            if flags and "incomplete" in flags.lower():
                entry["incomplete"] = True

            if address not in adjacencies:
                adjacencies[address] = {}
            adjacencies[address][interface] = entry

        if not adjacencies:
            msg = "No adjacency entries found in output"
            raise ValueError(msg)

        return ShowAdjacencyResult(adjacencies=adjacencies)
