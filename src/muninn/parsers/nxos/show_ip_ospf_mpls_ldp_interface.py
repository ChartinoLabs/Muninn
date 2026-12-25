"""Parser for 'show ip ospf mpls ldp interface' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, OspfProcessId, VrfName
from muninn.tags import ParserTag

from ._routing import blocks, fields, insert, interface_name, lines_of, present

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_ospf_mpls_ldp_interface import (
        ShowIpOspfMplsLdpInterfaceResultWithNulls,
    )


class LdpInterface(TypedDict):
    """LDP configuration and synchronization for one interface."""

    area: NotRequired[str]
    ldp_autoconfig: NotRequired[str]
    ldp_sync: NotRequired[str]
    sync_requirement: NotRequired[str]
    sync_status: NotRequired[str]
    state: NotRequired[str]
    network_type: NotRequired[str]


class ProcessEntry(TypedDict):
    """LDP interfaces in one OSPF process."""

    interfaces: dict[InterfaceName, LdpInterface]


class VrfEntry(TypedDict):
    """OSPF processes in this VRF."""

    processes: dict[OspfProcessId, ProcessEntry]


_INTERFACE = re.compile(r"(\S+) - Process ID (\S+) VRF (\S+), area(?:\s+(\S+))?")
_FIELDS = (
    r"LDP Autoconfig (?:is )?(?P<ldp_autoconfig>.+)",
    r"LDP Sync (?:is )?(?P<ldp_sync>[^,]+), (?:is )?(?P<sync_requirement>.+?)"
    r"(?: and (?:is )?(?P<sync_status>.+))?",
    r"State (?P<state>[^,]+), Network type(?:\s+(?P<network_type>.+))?",
)


class ShowIpOspfMplsLdpInterfaceResult(TypedDict):
    """Schema for 'show ip ospf mpls ldp interface' output."""

    vrfs: dict[VrfName, VrfEntry]


@register(
    OS.CISCO_NXOS,
    rf"show ip ospf mpls ldp interface (?P<interface>(?!.*\|){INTERFACE_ARGUMENT})",
    doc_template="show ip ospf mpls ldp interface <interface>",
)
@register(
    OS.CISCO_NXOS,
    r"show ip ospf mpls ldp interface(?: vrf (?P<vrf>[^|\s]+))?",
    doc_template="show ip ospf mpls ldp interface [vrf <vrf>]",
)
class ShowIpOspfMplsLdpInterfaceParser(
    BaseParser[
        ShowIpOspfMplsLdpInterfaceResult, "ShowIpOspfMplsLdpInterfaceResultWithNulls"
    ]
):
    """Parse 'show ip ospf mpls ldp interface' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfMplsLdpInterfaceResult:
        """Group the CLI output by VRF and process."""
        vrfs: dict[str, VrfEntry] = {}
        for header, lines in blocks(lines_of(output), _INTERFACE):
            name, process, vrf, area = header.groups()
            processes = vrfs.setdefault(vrf, {"processes": {}})["processes"]
            interfaces = processes.setdefault(process, {"interfaces": {}})["interfaces"]
            entry = fields(lines, _FIELDS)
            if present(area):
                entry["area"] = area
            insert(
                interfaces, interface_name(name), cast(LdpInterface, entry), header[0]
            )
        return {"vrfs": vrfs}
