"""Parser for 'show ip ospf sham-links' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborRouterId, OspfProcessId, VrfName
from muninn.tags import ParserTag

from ._ospf_adjacency import NEIGHBOR, Neighbor, neighbor
from ._ospf_links import Link, link_fields
from ._routing import MISSING, blocks, insert, interface_name, lines_of, present

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_ospf_sham_links import (
        ShowIpOspfShamLinksResultWithNulls,
    )


class ShamLink(Link):
    """Sham link and its optional neighbor information."""

    line_protocol: NotRequired[str]
    destination_ip_address: NotRequired[str]
    neighbors_detail: NotRequired[dict[NeighborRouterId, Neighbor]]


class ProcessEntry(TypedDict):
    """Sham links by name."""

    sham_links: dict[InterfaceName, ShamLink]


class VrfEntry(TypedDict):
    """OSPF processes in this VRF."""

    processes: dict[OspfProcessId, ProcessEntry]


_HEADER = re.compile(r"(SL\S+) line protocol is (.+)")
_DESTINATION = re.compile(rf"Destination IP address: ({IPV4_ADDRESS}|{MISSING})")


def _details(
    link: ShamLink, lines: list[str], vrf: str, process: str, name: str
) -> None:
    if lines and (destination := _DESTINATION.fullmatch(lines[0])):
        if present(destination[1]):
            link["destination_ip_address"] = destination[1]
        lines = lines[1:]
    if not lines:
        return
    for header, body in blocks(lines, NEIGHBOR):
        location, entry = neighbor(header, body)
        if (location[1], location[2], interface_name(location[4])) != (
            process,
            vrf,
            name,
        ):
            raise ValueError(f"Inconsistent sham link location: {location[0]}")
        insert(link.setdefault("neighbors_detail", {}), header[1], entry, header[0])


class ShowIpOspfShamLinksResult(TypedDict):
    """Schema for 'show ip ospf sham-links' output."""

    vrfs: dict[VrfName, VrfEntry]


@register(
    OS.CISCO_NXOS,
    r"show ip ospf sham-links(?: vrf (?P<vrf>[^|\s]+))?",
    doc_template="show ip ospf sham-links [vrf <vrf>]",
)
class ShowIpOspfShamLinksParser(
    BaseParser[ShowIpOspfShamLinksResult, "ShowIpOspfShamLinksResultWithNulls"]
):
    """Parse 'show ip ospf sham-links' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfShamLinksResult:
        """Group the CLI output by VRF and process."""
        vrfs: dict[str, VrfEntry] = {}
        for header, lines in blocks(lines_of(output), _HEADER):
            vrf, process, entry, details = link_fields(lines)
            name = interface_name(header[1])
            link = cast(ShamLink, entry)
            if present(header[2]):
                link["line_protocol"] = header[2]
            _details(link, details, vrf, process, name)
            processes = vrfs.setdefault(vrf, {"processes": {}})["processes"]
            links = processes.setdefault(process, {"sham_links": {}})["sham_links"]
            insert(links, name, link, header[0])
        return {"vrfs": vrfs}
