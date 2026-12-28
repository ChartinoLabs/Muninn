"""Parse IOS-XE show ip multicast."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import content_lines, read_fields
from muninn.parsers.iosxe._routing import VRF_ARGUMENT
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_multicast import ShowIpMulticastResultWithNulls


class ShowIpMulticastResult(TypedDict, total=False):
    """Multicast routing settings and limits."""

    multicast_routing: str
    multicast_multipath: str
    multipath_algorithm: str
    route_limit: str
    fallback_group_mode: str
    filter_autorp_boundaries: int
    mofrr: str


_FIELDS = (
    r"Multicast Routing: (?P<multicast_routing>.+)",
    r"Multicast Multipath: (?P<multicast_multipath>[^()]+?)"
    r"(?: \(algorithm: (?P<multipath_algorithm>.+)\))?",
    r"Multicast Route limit: (?P<route_limit>.+)",
    r"Multicast Fallback group mode: (?P<fallback_group_mode>.+)",
    r"Number of multicast boundaries configured with filter-autorp option: "
    r"(?P<filter_autorp_boundaries>.+)",
    r"MoFRR: (?P<mofrr>.+)",
)


@register(
    OS.CISCO_IOSXE,
    rf"show ip multicast vrf (?P<vrf>{VRF_ARGUMENT})",
    doc_template="show ip multicast vrf <vrf>",
)
@register(OS.CISCO_IOSXE, "show ip multicast")
class ShowIpMulticastParser(
    BaseParser[ShowIpMulticastResult, "ShowIpMulticastResultWithNulls"]
):
    """Parse show ip multicast."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpMulticastResult:
        """Read the printed settings and optional multipath algorithm."""
        fields: dict[str, object] = {}
        for line in content_lines(output):
            if line != "Multicast Service-Reflect Capabilities:":
                read_fields(fields, line, _FIELDS, {"filter_autorp_boundaries"})
        if not fields:
            raise ValueError("Missing multicast routing settings")
        return cast(ShowIpMulticastResult, fields)
