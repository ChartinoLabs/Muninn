"""Parse IOS-XE show <af> rpf <mroute>."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._mpls import PLACEHOLDER
from muninn.parsers.iosxe._multicast import read_fields, unset
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SourceAddress, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_rpf import ShowIpRpfResultWithNulls


class Lookup(TypedDict, total=False):
    """Names, routing information, and lookup policy for one RPF source."""

    hostname: str
    rpf_interface: str
    rpf_neighbor: str
    neighbor_name: str
    neighbor_detail: str
    rpf_route_mask: str
    rpf_type: str
    protocol: str
    recursion_count: int
    metric_preference: int
    metric: int
    lookup_preference: str
    multicast_multipath: str
    rpf_topology: str
    originated_from: str
    vrf_selection: str


class ShowIpRpfResult(TypedDict, total=False):
    """RPF lookups by source, scoped by the selected VRF when printed."""

    sources: dict[SourceAddress, Lookup]
    vrfs: dict[VrfName, dict[SourceAddress, Lookup]]


_IPV6 = r"[\da-fA-F.]*:[\da-fA-F:.]+"
_HEADER = rf"RPF information for (?:(\S+) \(({IPV4_ADDRESS})\)|({_IPV6}))"
_FIELDS = (
    r"RPF interface: (?P<rpf_interface>.+)",
    r"RPF neighbor: (?P<neighbor_name>\S+) \((?P<rpf_neighbor>\S+)\)"
    r"(?: - (?P<neighbor_detail>.+))?",
    r"RPF route/mask: (?P<rpf_route_mask>\S+)",
    r"RPF type: (?P<rpf_type>[^()]+?)(?: \((?P<protocol>[^()]*)\))?",
    rf"RPF neighbor: (?P<rpf_neighbor>{_IPV6}|{PLACEHOLDER})",
    r"RPF recursion count: (?P<recursion_count>.+)",
    r"Metric preference: (?P<metric_preference>.+)",
    r"Metric: (?P<metric>.+)",
    r"Doing (?P<lookup_preference>.+) lookups across tables",
    r"Multicast Multipath (?P<multicast_multipath>.+)\.",
    r"RPF topology: (?P<rpf_topology>[^,]+)"
    r"(?:, originated from (?P<originated_from>.+))?",
    r"Using (?P<vrf_selection>.+), RPF VRF: (?P<vrf>\S+)",
)


def _lookup(hostname: str, rows: list[str]) -> tuple[str | None, Lookup]:
    fields: dict[str, object] = {}
    if not unset(hostname):
        fields["hostname"] = hostname
    seen: set[str] = set()
    for line in rows:
        label = line.partition(":")[0]
        if label in seen:
            raise ValueError(f"Duplicate RPF field: {line}")
        seen.add(label)
        read_fields(
            fields, line, _FIELDS, {"recursion_count", "metric_preference", "metric"}
        )
    if isinstance(name := fields.get("rpf_interface"), str):
        fields["rpf_interface"] = canonical_interface_name(name, os=OS.CISCO_IOSXE)
    vrf = cast(str | None, fields.pop("vrf", None))
    return vrf, cast(Lookup, fields)


@register(
    OS.CISCO_IOSXE,
    r"show (?P<af>ip|ipv6) rpf vrf (?P<vrf>[^\s|]+) "
    rf"(?P<mroute>{IPV4_ADDRESS}|{_IPV6})",
    doc_template="show <af> rpf vrf <vrf> <mroute>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show (?P<af>ip|ipv6) rpf (?P<mroute>{IPV4_ADDRESS}|{_IPV6})",
    doc_template="show <af> rpf <mroute>",
)
class ShowIpRpfParser(BaseParser[ShowIpRpfResult, "ShowIpRpfResultWithNulls"]):
    """Parse show <af> rpf <mroute>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpRpfResult:
        """Keep named hosts and the route mask exactly as printed."""
        result = ShowIpRpfResult()
        for header, rows in blocks(cli_lines(output), _HEADER):
            vrf, entry = _lookup(header[1] or "", rows)
            if vrf:
                sources = result.setdefault("vrfs", {}).setdefault(vrf, {})
            else:
                sources = result.setdefault("sources", {})
            add(sources, header[2] or header[3], entry, header[0])
        if not result:
            raise ValueError("No RPF information")
        return result
