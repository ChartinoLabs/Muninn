"""Parse IOS-XE FED IPv4 and IPv6 route tables."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER, PLACEHOLDER
from ._evpn import cells
from ._fed_access import HEX, VrfId, fed_lines
from ._fed_ifm import entry
from ._fed_punt import column_row
from ._fields import CELL, add
from ._security import IP_ADDRESS, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_ip_route import (
        ShowFedIpRouteResultWithNulls,
    )

ObjectId = Annotated[str, SchemaDoc("Route object ID.")]


class Route(TypedDict):
    """Address, mask, and forwarding parent in the NPI table."""

    address: NotRequired[str]
    mask_length: NotRequired[int]
    parent_type: NotRequired[str]
    parent_object_id: NotRequired[str]
    sgt: NotRequired[int]


class ObjectTable(TypedDict):
    """NPI route entries by object ID."""

    number_of_entries: NotRequired[int]
    routes: dict[ObjectId, Route]


class Destination(TypedDict, total=False):
    """Hardware destination and hit information."""

    htm: str
    flags: str
    sgt: int
    dgid: str
    mpls: str
    last_modified: str
    seconds_since_hit: int | str


class DestinationTable(TypedDict):
    """Destinations by VRF and prefix."""

    vrfs: dict[VrfId, dict[Prefix, Destination]]


ShowFedIpRouteResult = ObjectTable | DestinationTable


def _destinations(lines: Lines) -> DestinationTable:
    header = lines.expect(
        r"vrf\s+dest\s+htm\s+flags\s+SGT\s+DGID\s+MPLS\s+Last-modified\s+SecsSinceHit"
    )
    starts = [word.start() for word in re.finditer(r"\S+", header[0])]
    lines.expect(r"[-\s]+")
    result = DestinationTable(vrfs={})
    pattern = (
        rf"(\d+)\s+(\S+/\d+)\s+({CELL})\s+({CELL})\s+({NUMBER})\s+({CELL})\s+"
        rf"(?:({CELL})\s+)?(\d+/\d+/\d+ \d+:\d+:\d+\.\d+|{PLACEHOLDER})"
        rf"\s+({CELL})"
    )
    if not lines.rows:
        raise ValueError("Missing FED destinations")
    for line in lines.rows:
        # A lone value in the DGID and MPLS columns can belong to either.
        values = cells(line, starts)
        normalized = " ".join(value or "-" for value in values)
        # Short replacements such as N/A can also close up the padding.
        row = re.fullmatch(pattern, normalized) or re.fullmatch(pattern, line)
        if not row:
            raise ValueError(f"Invalid FED destination: {line}")
        data = entry(
            Destination,
            "htm flags sgt dgid mpls last_modified seconds_since_hit",
            [value or "" for value in row.groups()[2:]],
            row[0],
        )
        add(result["vrfs"].setdefault(row[1], {}), row[2], data, line)
    return result


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip route",
    doc_template="show platform software fed switch <switch> ip route",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ip route",
    doc_template="show platform software fed <mode> ip route",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip route vrf "
    r"(?P<vrf_name>[^\s|]+)",
    doc_template="show platform software fed switch <switch> ip route vrf <vrf-name>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ip route vrf "
    r"(?P<vrf_name>[^\s|]+)",
    doc_template="show platform software fed <mode> ip route vrf <vrf-name>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ipv6 route",
    doc_template="show platform software fed switch <switch> ipv6 route",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ipv6 route",
    doc_template="show platform software fed <mode> ipv6 route",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ipv6 route vrf "
    r"(?P<vrf_name>[^\s|]+)",
    doc_template="show platform software fed switch <switch> ipv6 route vrf <vrf-name>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ipv6 route vrf "
    r"(?P<vrf_name>[^\s|]+)",
    doc_template="show platform software fed <mode> ipv6 route vrf <vrf-name>",
)
class ShowFedIpRouteParser(
    BaseParser[ShowFedIpRouteResult, "ShowFedIpRouteResultWithNulls"]
):
    """Parse FED IPv4 and IPv6 route tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedIpRouteResult:
        """Read IPv4 and IPv6 route tables."""
        lines = fed_lines(output)
        if lines.next_line.startswith("vrf"):
            return _destinations(lines)
        count = lines.expect(rf"Number of npi_ipv([46])route entries\s*=\s*({NUMBER})")
        header = lines.expect(
            rf"Object ID\s+IPv{count[1]} Address\s+Mask Length"
            r"\s+Parent Type\s+Parent ObjectID(\s+SGT)?"
        )
        starts = tuple(
            m.start()
            for m in re.finditer(
                r"IPv[46] Address|Mask Length|Parent Type|Parent ObjectID|SGT",
                header[0],
            )
        )
        result = ObjectTable(routes={})
        if count[2].isdecimal():
            result["number_of_entries"] = int(count[2])
        pattern = (
            rf"({HEX})\s+({IP_ADDRESS}|{PLACEHOLDER})\s+"
            rf"({NUMBER})\s+({CELL})\s+({CELL})"
        )
        keys = "address mask_length parent_type parent_object_id"
        if header[1]:
            pattern += rf"\s+({NUMBER})"
            keys += " sgt"
        while lines.rows:
            row = column_row(lines, pattern, starts)
            route = entry(Route, keys, list(row.groups()[1:]), row[0])
            add(result["routes"], row[1], route, row[0])
        if not result["routes"] and result.get("number_of_entries") != 0:
            raise ValueError("Missing NPI routes")
        return result
