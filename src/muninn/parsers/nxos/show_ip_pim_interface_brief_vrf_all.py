"""Parse 'show ip pim interface brief vrf all' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._multicast import (
    insert,
    interface,
    number,
    present,
    table_rows,
    vrf_blocks,
)
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import (
    InterfaceName,
    VrfName,
)
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_pim_interface_brief_vrf_all import (
        ShowIpPimInterfaceBriefVrfAllResultWithNulls,
    )


class PimInterface(TypedDict):
    """PIM interface brief information."""

    ip_address: NotRequired[str]
    dr_address: NotRequired[str]
    neighbor_count: NotRequired[int]
    border_interface: NotRequired[str]


class PimVrf(TypedDict):
    """PIM interfaces for one VRF."""

    interfaces: dict[InterfaceName, PimInterface]


class ShowIpPimInterfaceBriefVrfAllResult(TypedDict):
    """PIM interfaces by VRF."""

    vrfs: dict[VrfName, PimVrf]


_COLUMNS = ("Interface", "IP Address", "PIM DR Address", "Neighbor", "Border")
_ROW = re.compile(rf"({INTERFACE_NAME})\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)")


@register(OS.CISCO_NXOS, "show ip pim interface brief vrf all")
class ShowIpPimInterfaceBriefVrfAllParser(
    BaseParser[
        ShowIpPimInterfaceBriefVrfAllResult,
        "ShowIpPimInterfaceBriefVrfAllResultWithNulls",
    ]
):
    """Parse 'show ip pim interface brief vrf all' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpPimInterfaceBriefVrfAllResult:
        """Parse 'show ip pim interface brief vrf all' output."""
        vrfs: dict[str, PimVrf] = {}
        for name, rows in vrf_blocks(output, "PIM Interface Status"):
            entries: dict[str, PimInterface] = {}
            insert(vrfs, name, PimVrf(interfaces=entries), name)
            for line in table_rows(rows, _COLUMNS, "Count Interface"):
                if not (m := _ROW.fullmatch(line)):
                    raise ValueError(f"Invalid PIM interface brief row: {line}")
                entry: PimInterface = {}
                if present(m[4]):
                    entry["neighbor_count"] = number(m[4], line)
                if present(m[5]):
                    entry["border_interface"] = m[5]
                if present(m[2]):
                    entry["ip_address"] = m[2]
                if present(m[3]):
                    entry["dr_address"] = m[3]
                insert(entries, interface(m[1]), entry, line)
        if not any(v["interfaces"] for v in vrfs.values()):
            raise ValueError("No PIM interfaces")
        return {"vrfs": vrfs}
