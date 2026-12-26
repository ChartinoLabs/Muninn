"""IOS-XR BGP advertised prefix counts."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._igp_lines import Lines
from ._mpls import IP_ADDRESS

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_neighbors_advertised_count import (
        ResultWithNulls,
    )


class Result(TypedDict):
    """Number of prefixes advertised to the queried neighbor."""

    prefixes_advertised: int


@register(
    OS.CISCO_IOSXR,
    (
        r"show bgp (?P<address_family>[\w-]+(?: [\w-]+)?) "
        rf"neighbors (?P<neighbor>{IP_ADDRESS}) advertised-count"
    ),
    doc_template="show bgp <address-family> neighbors <neighbor> advertised-count",
)
class ShowBgpNeighborsAdvertisedCountParser(BaseParser[Result, "ResultWithNulls"]):
    """Read BGP advertised prefix counts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the CLI output."""
        lines = Lines(output)
        count = lines.require(r"No of prefixes Advertised:\s+(\d+)")
        if lines.line:
            raise ValueError(lines.line)
        return {"prefixes_advertised": int(count[1])}
