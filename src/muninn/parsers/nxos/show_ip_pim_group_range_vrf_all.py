"""Parse 'show ip pim group-range vrf all' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._multicast import insert, present, table_rows, vrf_blocks
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import (
    Prefix,
    VrfName,
)
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_pim_group_range_vrf_all import (
        ShowIpPimGroupRangeVrfAllResultWithNulls,
    )


class Range(TypedDict):
    """PIM group-range information."""

    action: NotRequired[str]
    mode: NotRequired[str]
    rp_address: NotRequired[str]
    shared_tree_range: NotRequired[str]
    origin: NotRequired[str]


class PimVrf(TypedDict):
    """PIM ranges for one VRF."""

    ranges: dict[Prefix, Range]


class ShowIpPimGroupRangeVrfAllResult(TypedDict):
    """PIM ranges by VRF."""

    vrfs: dict[VrfName, PimVrf]


_COLUMNS = ("Group-range", "Action", "Mode", "RP-address", "Shrd-tree-range", "Origin")
_ROW = re.compile(rf"({IPV4_PREFIX})\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)")


@register(OS.CISCO_NXOS, "show ip pim group-range vrf all")
class ShowIpPimGroupRangeVrfAllParser(
    BaseParser[
        ShowIpPimGroupRangeVrfAllResult, "ShowIpPimGroupRangeVrfAllResultWithNulls"
    ]
):
    """Parse 'show ip pim group-range vrf all' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpPimGroupRangeVrfAllResult:
        """Parse 'show ip pim group-range vrf all' output."""
        vrfs: dict[str, PimVrf] = {}
        for name, rows in vrf_blocks(output, "PIM Group-Range Configuration"):
            entries: dict[str, Range] = {}
            insert(vrfs, name, PimVrf(ranges=entries), name)
            for line in table_rows(rows, _COLUMNS):
                if not (m := _ROW.fullmatch(line)):
                    raise ValueError(f"Invalid PIM group-range row: {line}")
                entry: Range = {}
                if present(m[2]):
                    entry["action"] = m[2]
                if present(m[3]):
                    entry["mode"] = m[3]
                if present(m[6]):
                    entry["origin"] = m[6]
                if present(m[4]):
                    entry["rp_address"] = m[4]
                if present(m[5]):
                    entry["shared_tree_range"] = m[5]
                insert(entries, m[1], entry, line)
        if not any(v["ranges"] for v in vrfs.values()):
            raise ValueError("No PIM ranges")
        return {"vrfs": vrfs}
