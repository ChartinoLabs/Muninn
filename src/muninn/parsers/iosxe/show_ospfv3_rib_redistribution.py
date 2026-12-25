"""Parse IOS-XE show ospfv3 rib redistribution output."""

import re
from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospfv3 import (
    VALUE,
    VRF_FAMILY,
    blocks,
    insert,
    number_or_text,
    parse_processes,
    reported,
)
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import AddressFamily, OspfProcessId, Prefix, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ospfv3_rib_redistribution import (
        ShowOspfv3RibRedistributionResultWithNulls,
    )


class RouteEntry(TypedDict):
    """External route, redistribution source, and next hop."""

    type: NotRequired[int | str]
    metric: NotRequired[int | str]
    tag: NotRequired[int]
    source_protocol: NotRequired[str]
    source_process_id: NotRequired[str]
    source_vrf: NotRequired[str]
    connected: NotRequired[bool]
    next_hop: NotRequired[str]
    interface: NotRequired[str]


class FamilyEntry(TypedDict):
    """Redistributed routes by prefix."""

    router_id: str
    routes: dict[Prefix, RouteEntry]


class VrfEntry(TypedDict):
    """Address families in a named VRF."""

    address_families: dict[AddressFamily, FamilyEntry]


class ProcessEntry(TypedDict):
    """Unscoped address families and named VRFs in one OSPFv3 process."""

    address_families: NotRequired[dict[AddressFamily, FamilyEntry]]
    vrfs: NotRequired[dict[VrfName, VrfEntry]]


class ShowOspfv3RibRedistributionResult(TypedDict):
    """OSPFv3 data by process and address family."""

    processes: dict[OspfProcessId, ProcessEntry]


_ROUTE = re.compile(
    rf"(?P<prefix>[\da-fA-F:.]+/\d+), type (?P<type>{VALUE}), "
    rf"metric (?P<metric>{VALUE}), "
    rf"tag (?P<tag>{VALUE}), from (?P<protocol>{VALUE})(?: (?P<process>[^(\s]+))?"
    r"(?: \(vrf (?P<vrf>\S+)\))?(?P<connected> \(connected\))?"
)
_VIA = re.compile(r"via ([^,\s]+)(?:,\s*(\S+)?)?")


def _read_via(entry: RouteEntry, line: str) -> None:
    if not (via := _VIA.fullmatch(line)):
        raise ValueError(f"Invalid redistribution next hop: {line}")
    interface = via[2]
    if INTERFACE_NAME_RE.fullmatch(via[1]) and "," not in line:
        interface = via[1]
    elif reported(via[1]):
        try:
            ip_address(via[1])
        except ValueError as exc:
            raise ValueError(f"Invalid redistribution next hop: {line}") from exc
        entry["next_hop"] = via[1]
    if reported(interface):
        if not INTERFACE_NAME_RE.fullmatch(interface):
            raise ValueError(f"Invalid redistribution interface: {line}")
        entry["interface"] = canonical_interface_name(interface, os=OS.CISCO_IOSXE)


def _route_attributes(header: re.Match[str]) -> RouteEntry:
    entry = RouteEntry()
    if reported(header["type"]):
        entry["type"] = number_or_text(header["type"])
    if reported(header["metric"]):
        entry["metric"] = number_or_text(header["metric"])
    if reported(header["tag"]):
        if not header["tag"].isdecimal():
            raise ValueError(f"Invalid redistribution tag: {header[0]}")
        entry["tag"] = int(header["tag"])
    if reported(header["protocol"]):
        entry["source_protocol"] = header["protocol"]
    if reported(header["process"]):
        entry["source_process_id"] = header["process"]
    if reported(header["vrf"]):
        entry["source_vrf"] = header["vrf"]
    if header["connected"]:
        entry["connected"] = True
    return entry


def _parse_family(lines: list[str]) -> dict[str, dict[str, RouteEntry]]:
    routes: dict[str, RouteEntry] = {}
    for header, body in blocks(lines, _ROUTE):
        entry = _route_attributes(header)
        if len(body) > 1:
            raise ValueError(f"Unexpected redistribution lines for {header[0]}: {body}")
        if body:
            _read_via(entry, body[0])
        insert(routes, header["prefix"], entry, header[0])
    return {"routes": routes}


@register(
    OS.CISCO_IOSXE,
    r"show ospfv3 vrf (?P<vrf>[^\s|]+) rib redistribution",
    doc_template="show ospfv3 vrf <vrf> rib redistribution",
)
@register(OS.CISCO_IOSXE, "show ospfv3 rib redistribution")
class ShowOspfv3RibRedistributionParser(
    BaseParser[
        ShowOspfv3RibRedistributionResult, "ShowOspfv3RibRedistributionResultWithNulls"
    ]
):
    """Parse show ospfv3 rib redistribution."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfv3RibRedistributionResult:
        """Read the reported ospfv3 rib redistribution data."""
        return ShowOspfv3RibRedistributionResult(
            processes=parse_processes(output, _parse_family, VRF_FAMILY)
        )
