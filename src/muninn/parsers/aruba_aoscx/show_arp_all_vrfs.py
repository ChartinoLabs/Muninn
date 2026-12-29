"""Parse Aruba AOS-CX 'show arp all-vrfs' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.aruba_aoscx._aoscx_fields import (
    cells,
    insert,
    lines,
    number,
    split_at,
    table,
    words,
)
from muninn.patterns import IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import NeighborAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_aoscx.show_arp_all_vrfs import ShowArpAllVrfsResultWithNulls


class ArpEntry(TypedDict, total=False):
    """Neighbor link-layer address and port information."""

    mac_address: str
    port: str
    physical_port: str
    state: str


class ShowArpAllVrfsResult(TypedDict):
    """IPv4 ARP entries grouped by VRF."""

    vrfs: dict[VrfName, dict[NeighborAddress, ArpEntry]]
    total_entries: NotRequired[int]


_HEADER = "IPv4 Address MAC Port Physical Port State VRF"
_TOTAL = re.compile(r"Total Number Of ARP Entries Listed-\s+(\S+)\.")


@register(OS.ARUBA_AOSCX, "show arp all-vrfs")
class ShowArpAllVrfsParser(
    BaseParser[ShowArpAllVrfsResult, "ShowArpAllVrfsResultWithNulls"]
):
    """Parse 'show arp all-vrfs'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP, ParserTag.VRF})

    @classmethod
    def parse(cls, output: str) -> ShowArpAllVrfsResult:
        """Read the ARP rows and the printed total."""
        rows = lines(output, cls.command)
        heading = (
            rows[0]
            .replace("IPv4 Address", "IPv4_Address")
            .replace("Physical Port", "Physical_Port")
        )
        rows, footer = split_at(table(rows, _HEADER), _TOTAL)
        result = ShowArpAllVrfsResult(vrfs={})
        if len(footer) > 1:
            raise ValueError(f"Unexpected data after ARP total: {footer[1]}")
        if footer and (total := _TOTAL.fullmatch(footer[0])) and populated(total[1]):
            result["total_entries"] = number(total[1], footer[0])
        for row in rows:
            address, *values, vrf = words(row, heading)
            if not IPV4_ADDRESS_RE.fullmatch(address) or not populated(vrf):
                raise ValueError(f"Invalid ARP row: {row}")
            entry = cells(
                row,
                ("mac_address", "port", "physical_port", "state"),
                values,
                ports=("port", "physical_port"),
            )
            insert(
                result["vrfs"].setdefault(vrf, {}),
                address,
                cast(ArpEntry, entry),
                row,
            )
        if not result["vrfs"] and result.get("total_entries") != 0:
            raise ValueError("Missing ARP entries")
        return result
