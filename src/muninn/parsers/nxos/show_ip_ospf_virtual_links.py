"""Parser for 'show ip ospf virtual-links' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import OspfProcessId, SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._ospf_adjacency import Adjacency, adjacency
from ._ospf_links import Link, link_fields
from ._routing import blocks, fields, insert, interface_name, lines_of, present

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_ospf_virtual_links import (
        ShowIpOspfVirtualLinksResultWithNulls,
    )


class VirtualLink(Link):
    """Virtual link endpoint, transit path, and adjacency."""

    router_id: str
    status: NotRequired[str]
    transit_area: NotRequired[str]
    interface: NotRequired[str]
    remote_address: NotRequired[str]
    adjacency: NotRequired[Adjacency]


class ProcessEntry(TypedDict):
    """Virtual links keyed by their printed names."""

    virtual_links: dict[Annotated[str, SchemaDoc("Virtual link name.")], VirtualLink]


class VrfEntry(TypedDict):
    """OSPF processes in this VRF."""

    processes: dict[OspfProcessId, ProcessEntry]


_HEADER = re.compile(rf"Virtual link (\S+) to router ({IPV4_ADDRESS}) is (.+)")
_TRANSIT = (
    r"Transit area (?P<transit_area>\S+), via interface (?P<interface>\S+), "
    r"remote addr (?P<remote_address>\S+)",
)


class ShowIpOspfVirtualLinksResult(TypedDict):
    """Schema for 'show ip ospf virtual-links' output."""

    vrfs: dict[VrfName, VrfEntry]


@register(
    OS.CISCO_NXOS,
    r"show ip ospf virtual-links(?: vrf (?P<vrf>[^|\s]+))?",
    doc_template="show ip ospf virtual-links [vrf <vrf>]",
)
class ShowIpOspfVirtualLinksParser(
    BaseParser[ShowIpOspfVirtualLinksResult, "ShowIpOspfVirtualLinksResultWithNulls"]
):
    """Parse 'show ip ospf virtual-links' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfVirtualLinksResult:
        """Group the CLI output by VRF and process."""
        vrfs: dict[str, VrfEntry] = {}
        for header, lines in blocks(lines_of(output), _HEADER):
            transit = {}
            if lines and lines[0].startswith("Transit area "):
                transit = fields([lines.pop(0)], _TRANSIT, interface=interface_name)
            vrf, process, entry, details = link_fields(lines)
            entry.update(transit, router_id=header[2])
            if present(header[3]):
                entry["status"] = header[3]
            if details:
                entry["adjacency"] = adjacency(details)
            processes = vrfs.setdefault(vrf, {"processes": {}})["processes"]
            links = processes.setdefault(process, {"virtual_links": {}})[
                "virtual_links"
            ]
            insert(links, header[1], cast(VirtualLink, entry), header[0])
        return {"vrfs": vrfs}
