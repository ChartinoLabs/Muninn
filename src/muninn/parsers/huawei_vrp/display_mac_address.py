"""Parse Huawei VRP 'display mac-address' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import count, insert, lines, port_name
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_mac_address import (
        DisplayMacAddressResultWithNulls,
    )


MacAddress = Annotated[str, SchemaDoc("Learned MAC address.")]


class MacEntry(TypedDict, total=False):
    """Source interface, learning type, VSI and bridge domain."""

    learned_from: str
    type: str
    vsi: str
    bd: str


class DisplayMacAddressResult(TypedDict):
    """MAC addresses in each VLAN and the displayed item count."""

    vlans: dict[VlanId, dict[MacAddress, MacEntry]]
    total: NotRequired[int]


_ROW = re.compile(r"(\S+)\s+(\d+)/([^/\s]+)(?:/([^/\s]+))?\s+(\S+)(?:\s+(\S+))?")


def _entry(match: re.Match[str], heading: str) -> MacEntry:
    line = match[0]
    _, _, vsi, bd, port, kind = match.groups()
    if kind is None and match.start(5) >= heading.index("Type"):
        port, kind = "", port
    entry = MacEntry()
    if populated(vsi):
        entry["vsi"] = vsi
    if populated(bd):
        entry["bd"] = bd
    if populated(port):
        entry["learned_from"] = port_name(port, line)
    if populated(kind):
        entry["type"] = kind
    return entry


@register(OS.HUAWEI_VRP, "display mac-address")
class DisplayMacAddressParser(
    BaseParser[DisplayMacAddressResult, "DisplayMacAddressResultWithNulls"]
):
    """Parse 'display mac-address'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.MAC}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayMacAddressResult:
        """Parse the output of 'display mac-address'."""
        rows = lines(output)
        heading = " ".join(rows[0].split())
        if heading not in (
            "MAC Address VLAN/VSI/BD Learned-From Type",
            "MAC Address VLAN/VSI Learned-From Type",
        ):
            raise ValueError(f"Invalid MAC heading: {rows[0]}")
        total = re.fullmatch(r"Total items displayed\s*=\s*(\S+)", rows[-1])
        if not total:
            raise ValueError(f"Missing MAC total: {rows[-1]}")
        result = DisplayMacAddressResult(vlans={})
        if (number := count(total[1], total[0])) is not None:
            result["total"] = number
        for line in rows[1:-1]:
            match = _ROW.fullmatch(line)
            if not match or (match[4] is not None) != ("/BD" in heading):
                raise ValueError(f"Invalid MAC row: {line}")
            mac, vlan = match[1], match[2]
            entry = _entry(match, rows[0])
            insert(result["vlans"].setdefault(vlan, {}), mac, entry, line)
        return result
