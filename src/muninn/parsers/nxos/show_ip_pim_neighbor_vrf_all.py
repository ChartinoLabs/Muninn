"""Parse 'show ip pim neighbor vrf all' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._multicast import (
    insert,
    interface,
    present,
    table_rows,
    vrf_blocks,
)
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import (
    LocalInterface,
    NeighborAddress,
    VrfName,
)
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_pim_neighbor_vrf_all import (
        ShowIpPimNeighborVrfAllResultWithNulls,
    )


class Neighbor(TypedDict):
    """PIM neighbor information."""

    uptime: NotRequired[str]
    expires: NotRequired[str]
    dr_priority: NotRequired[int]
    bidir_capable: NotRequired[str]
    bfd_state: NotRequired[str]
    ecmp_redirect_capable: NotRequired[str]


class PimVrf(TypedDict):
    """PIM neighbors for one VRF."""

    neighbors: dict[LocalInterface, dict[NeighborAddress, Neighbor]]


class ShowIpPimNeighborVrfAllResult(TypedDict):
    """PIM neighbors by VRF."""

    vrfs: dict[VrfName, PimVrf]


_COLUMNS = (
    "Neighbor",
    "Interface",
    "Uptime",
    "Expires",
    "DR",
    "Bidir-",
    "BFD",
    "ECMP Redirect",
)
_ROW = re.compile(
    rf"({IPV4_ADDRESS})\s+({INTERFACE_NAME})\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)"
)


def _neighbor(m: re.Match[str]) -> Neighbor:
    entry: Neighbor = {}
    if present(m[3]):
        entry["uptime"] = m[3]
    if present(m[4]):
        entry["expires"] = m[4]
    if present(m[5]):
        if not m[5].isdecimal():
            raise ValueError(f"Invalid DR priority: {m[0]}")
        entry["dr_priority"] = int(m[5])
    if present(m[6]):
        entry["bidir_capable"] = m[6]
    if present(m[8]):
        entry["ecmp_redirect_capable"] = m[8]
    if present(m[7]):
        entry["bfd_state"] = m[7]
    return entry


@register(OS.CISCO_NXOS, "show ip pim neighbor vrf all")
class ShowIpPimNeighborVrfAllParser(
    BaseParser[ShowIpPimNeighborVrfAllResult, "ShowIpPimNeighborVrfAllResultWithNulls"]
):
    """Parse 'show ip pim neighbor vrf all' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpPimNeighborVrfAllResult:
        """Parse 'show ip pim neighbor vrf all' output."""
        vrfs: dict[str, PimVrf] = {}
        for name, rows in vrf_blocks(output, "PIM Neighbor Status"):
            entries: dict[str, dict[str, Neighbor]] = {}
            insert(vrfs, name, PimVrf(neighbors=entries), name)
            for line in table_rows(rows, _COLUMNS, "Priority Capable State Capable"):
                if not (m := _ROW.fullmatch(line)):
                    raise ValueError(f"Invalid PIM neighbor row: {line}")
                entry = _neighbor(m)
                insert(entries.setdefault(interface(m[2]), {}), m[1], entry, line)
        if not any(v["neighbors"] for v in vrfs.values()):
            raise ValueError("No PIM neighbors")
        return {"vrfs": vrfs}
