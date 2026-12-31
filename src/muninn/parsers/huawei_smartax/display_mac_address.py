"""Parse Huawei SmartAX display mac-address output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    FSP,
    MAC,
    Location,
    MacAddress,
    columns,
    insert,
    lines,
    match,
    number,
    port,
    present,
    table,
    without_legend,
)
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_mac_address import (
        DisplayMacAddressResultWithNulls,
    )


class MacEntry(TypedDict, total=False):
    """Service and forwarding information at a port."""

    service_port_index: int
    bundle_index: int
    type: str
    mac_type: str
    vpi: int
    vci: int


class DisplayMacAddressResult(TypedDict):
    """MAC locations within each VLAN."""

    vlans: dict[VlanId, dict[MacAddress, dict[Location, MacEntry]]]
    total: NotRequired[int]


_ROW = rf"(\S+\s+\S+\s+\S+)\s+({MAC})\s+(\S+)\s+({FSP})\s+(\S+\s+\S+)\s+(\d+)"
_NOTE = (
    "Note: F--Frame, S--Slot, P--Port, F/S/P indicates PW Index for PW, "
    "A--The MAC address is learned or configured on the aggregation port, "
    "VPI indicates ONT ID for PON, VCI indicates GEM index for GPON, "
    "v/e--vlan/encap, pritag--priority-tagged, "
    "ppp--pppoe, ip--ipoe, ip4--ipv4oe, ip6--ipv6oe"
)


def _entry(found: re.Match[str]) -> MacEntry:
    data = columns(
        found[0],
        f"{found[1]} {found[3]} {found[5]}",
        ("service_port_index", "bundle_index", "type", "mac_type", "vpi", "vci"),
        service_port_index=int,
        bundle_index=int,
        vpi=int,
        vci=int,
    )
    return cast(MacEntry, data)


@register(OS.HUAWEI_SMARTAX, "display mac-address")
@register(
    OS.HUAWEI_SMARTAX,
    r"display location (?P<mac>[0-9a-fA-F]{4}(?:-[0-9a-fA-F]{4}){2})",
    doc_template="display location <mac>",
)
@register(OS.HUAWEI_SMARTAX, "display location")
class DisplayMacAddressParser(
    BaseParser[DisplayMacAddressResult, "DisplayMacAddressResultWithNulls"]
):
    """Parse display mac-address."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MAC, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayMacAddressResult:
        """Read the reported mac address data."""
        rows = without_legend(
            lines(output, "It will take some time, please wait..."), _NOTE
        )
        data = table(
            rows,
            "SRV-P BUNDLE TYPE MAC MAC TYPE F /S /P VPI VCI VLAN ID",
            "INDEX INDEX",
        )
        result = DisplayMacAddressResult(vlans={})
        if data[-1].startswith("Total:"):
            total = match(r"Total:\s*(\S+)", data.pop())
            if present(total[1]):
                result["total"] = number(total[1], total[0])
        for row in data:
            found = match(_ROW, row)
            locations = (
                result["vlans"].setdefault(found[6], {}).setdefault(found[2], {})
            )
            insert(locations, port(found[4]), _entry(found), row)
        if not result["vlans"]:
            raise ValueError("Missing MAC rows")
        return result
