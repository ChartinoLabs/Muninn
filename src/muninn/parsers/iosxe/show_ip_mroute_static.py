"""Parse IOS-XE show ip mroute static."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._multicast import counter
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import NeighborAddress, Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_mroute_static import (
        ShowIpMrouteStaticResultWithNulls,
    )


class Route(TypedDict, total=False):
    """Static route distance."""

    distance: int


class ShowIpMrouteStaticResult(TypedDict):
    """Static multicast routes by prefix and RPF neighbor."""

    routes: dict[Prefix, dict[NeighborAddress, Route]]


@register(
    OS.CISCO_IOSXE,
    r"show ip mroute vrf (?P<vrf>[^\s|]+) static",
    doc_template="show ip mroute vrf <vrf> static",
)
@register(OS.CISCO_IOSXE, "show ip mroute static")
class ShowIpMrouteStaticParser(
    BaseParser[ShowIpMrouteStaticResult, "ShowIpMrouteStaticResultWithNulls"]
):
    """Parse show ip mroute static."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpMrouteStaticResult:
        """Keep separate RPF neighbors for the same prefix."""
        routes: dict[str, dict[str, Route]] = {}
        for line in cli_lines(output):
            match = re.fullmatch(
                rf"Mroute: ({IPV4_PREFIX}), RPF neighbor: ({IPV4_ADDRESS}), "
                r"distance: (.+)",
                line,
            )
            if not match:
                raise ValueError(f"Invalid static mroute: {line}")
            prefix, neighbor, distance = match.groups()
            entry = Route()
            if (value := counter(distance, line)) is not None:
                entry["distance"] = value
            add(routes.setdefault(prefix, {}), neighbor, entry, line)
        if not routes:
            raise ValueError("No static mroutes")
        return {"routes": routes}
