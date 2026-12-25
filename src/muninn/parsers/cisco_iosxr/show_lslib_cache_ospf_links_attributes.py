"""Parse IOS-XR show lslib cache ospf <process-id> links attributes."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

from ._cli_lines import check_new
from ._igp_lines import NUMBER, numbers
from ._lslib_ospf import (
    DESCRIPTOR,
    Identifier,
    InterfaceAddress,
    Link,
    link_descriptors,
    link_lines,
    read_attributes,
)

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_lslib_cache_ospf_links_attributes import (
        ResultWithNulls,
    )


class Result(TypedDict):
    """Cached links by identifier, local address, and neighbor address."""

    links: dict[Identifier, dict[InterfaceAddress, dict[NeighborAddress, Link]]]
    retrieved_entries: NotRequired[int]


@register(
    OS.CISCO_IOSXR,
    r"show lslib cache ospf (?P<process_id>\S+) links attributes",
    doc_template="show lslib cache ospf <process-id> links attributes",
)
class ShowLslibCacheOspfLinksAttributesParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show lslib cache ospf <process-id> links attributes output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.OSPF}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = link_lines(output)
        links: dict[str, dict[str, dict[str, Link]]] = {}
        while lines.line.startswith("["):
            row = lines.require(DESCRIPTOR)
            addresses = links.setdefault(row["identifier"], {})
            neighbors = addresses.setdefault(row["local"], {})
            check_new(neighbors, row["peer"], row[0])
            link = link_descriptors(row)
            read_attributes(lines, link)
            neighbors[row["peer"]] = link
        total = lines.require(rf"Retrieved {NUMBER} entries")
        if lines.line or not links:
            raise ValueError(lines.line or "Missing OSPF link entries")
        return Result(links=links, **numbers(retrieved_entries=total[1]))
