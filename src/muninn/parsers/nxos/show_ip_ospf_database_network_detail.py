"""Parser for 'show ip ospf database network detail' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AdvertisingRouter, AreaId, LinkStateId, OspfProcessId, VrfName
from muninn.tags import ParserTag

from ._ospf_database import PROCESS, Lsa, lsas
from ._routing import MISSING, blocks, insert, lines_of, present

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_ospf_database_network_detail import (
        ShowIpOspfDatabaseNetworkDetailResultWithNulls,
    )


class NetworkLsa(Lsa):
    """Network mask and attached router IDs."""

    network_mask: NotRequired[str]
    attached_routers: NotRequired[list[str]]


class AreaEntry(TypedDict):
    """Network link states for one area."""

    network: dict[LinkStateId, dict[AdvertisingRouter, NetworkLsa]]


class ProcessEntry(TypedDict):
    """Router ID and area databases."""

    router_id: str
    areas: dict[AreaId, AreaEntry]


class VrfEntry(TypedDict):
    """OSPF processes in this VRF."""

    processes: dict[OspfProcessId, ProcessEntry]


_AREA = re.compile(r"Network Link States \(Area (\S+)\)")
_ATTACHED = re.compile(rf"Attached Router: ({IPV4_ADDRESS})")


def _network(entry: dict[str, object], lines: list[str]) -> NetworkLsa:
    lsa = cast(NetworkLsa, entry)
    for line in lines:
        if mask := re.fullmatch(rf"Network Mask: (/\d+|{MISSING})", line):
            if "network_mask" in lsa:
                raise ValueError(f"Duplicate network mask: {line}")
            if present(mask[1]):
                lsa["network_mask"] = mask[1]
        elif router := _ATTACHED.fullmatch(line):
            lsa.setdefault("attached_routers", []).append(router[1])
        else:
            raise ValueError(f"Unrecognized network LSA row: {line}")
    return lsa


class ShowIpOspfDatabaseNetworkDetailResult(TypedDict):
    """Schema for 'show ip ospf database network detail' output."""

    vrfs: dict[VrfName, VrfEntry]


@register(
    OS.CISCO_NXOS,
    r"show ip ospf database network detail(?: vrf (?P<vrf>[^|\s]+))?",
    doc_template="show ip ospf database network detail [vrf <vrf>]",
)
class ShowIpOspfDatabaseNetworkDetailParser(
    BaseParser[
        ShowIpOspfDatabaseNetworkDetailResult,
        "ShowIpOspfDatabaseNetworkDetailResultWithNulls",
    ]
):
    """Parse 'show ip ospf database network detail' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfDatabaseNetworkDetailResult:
        """Group the CLI output by VRF and process."""
        vrfs: dict[str, VrfEntry] = {}
        for header, lines in blocks(lines_of(output), PROCESS):
            router, process, vrf = header.groups()
            processes = vrfs.setdefault(vrf, {"processes": {}})["processes"]
            entry: ProcessEntry = {"router_id": router, "areas": {}}
            insert(processes, process, entry, header[0])
            for area, body in blocks(lines, _AREA):
                insert(
                    entry["areas"], area[1], {"network": lsas(body, _network)}, area[0]
                )
        return {"vrfs": vrfs}
