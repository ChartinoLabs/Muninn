"""Parse IOS-XE L2VPN AToM cross-connects."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import CELL, add, cli_lines, is_placeholder
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_l2vpn_fp_active_atom import (
        ShowPlatformSoftwareL2vpnFpActiveAtomResultWithNulls,
    )

CrossConnectId = Annotated[str, SchemaDoc("AToM cross-connect XID.")]


class VlanInfo(TypedDict, total=False):
    """VLAN tag and EtherType parameters."""

    out_vlan_id: int
    in_vlan_id: int
    out_ether: str
    peer_vlan_id: int
    dot1q_any: int


class CrossConnect(TypedDict):
    """Attachment circuit and forwarding state for one cross-connect."""

    ifnumber: NotRequired[str]
    ac: NotRequired[str]
    iw: NotRequired[str]
    imp: NotRequired[str]
    imp_type: NotRequired[str]
    hw_info: NotRequired[str]
    om_id: NotRequired[int]
    state: NotRequired[str]
    interface_name: NotRequired[str]
    vlan_info: NotRequired[VlanInfo]


class ShowPlatformSoftwareL2vpnFpActiveAtomResult(TypedDict):
    """Reported table size and cross-connects."""

    number_of_entries: NotRequired[int]
    cross_connects: dict[CrossConnectId, CrossConnect]


_HEADER = rf"AToM Cross-Connect xid (\S+), ifnumber ({CELL})"
_AC = (
    rf"AC ({CELL})\(IW:([^)]+)\) -> Imp ({CELL})\(([^)]+)\), "
    rf"HW info: ({CELL}) \(om_id {NUMBER} (.+)\)"
)
_VLAN = (
    rf"VLAN Info: outVlan id: {NUMBER}, inVlan id: {NUMBER}, "
    rf"outEther: ({CELL}), peerVlan id: {NUMBER}, dot1qAny: {NUMBER}"
)


def _vlan(row: re.Match[str]) -> VlanInfo:
    info = VlanInfo()
    if row[1]:
        info["out_vlan_id"] = int(row[1])
    if row[2]:
        info["in_vlan_id"] = int(row[2])
    if not is_placeholder(row[3]):
        info["out_ether"] = row[3]
    if row[4]:
        info["peer_vlan_id"] = int(row[4])
    if row[5]:
        info["dot1q_any"] = int(row[5])
    return info


def _attachment(entry: CrossConnect, row: re.Match[str]) -> None:
    if not is_placeholder(row[1]):
        entry["ac"] = row[1]
    if not is_placeholder(row[2]):
        entry["iw"] = row[2]
    if not is_placeholder(row[3]):
        entry["imp"] = row[3]
    if not is_placeholder(row[4]):
        entry["imp_type"] = row[4]
    if not is_placeholder(row[5]):
        entry["hw_info"] = row[5]
    if row[6]:
        entry["om_id"] = int(row[6])
    if not is_placeholder(row[7]):
        entry["state"] = row[7]


def _cross_connect(lines: Lines, ifnumber: str) -> CrossConnect:
    entry = CrossConnect()
    if not is_placeholder(ifnumber):
        entry["ifnumber"] = ifnumber
    if row := lines.take(_AC):
        _attachment(entry, row)
    if name := lines.value(rf"Interface Name:\s*({CELL}|)"):
        entry["interface_name"] = canonical_interface_name(name, os=OS.CISCO_IOSXE)
    if vlan := lines.take(_VLAN):
        entry["vlan_info"] = _vlan(vlan)
    return entry


@register(OS.CISCO_IOSXE, "show platform software l2vpn fp active atom")
class ShowPlatformSoftwareL2vpnFpActiveAtomParser(
    BaseParser[
        ShowPlatformSoftwareL2vpnFpActiveAtomResult,
        "ShowPlatformSoftwareL2vpnFpActiveAtomResultWithNulls",
    ]
):
    """Parse L2VPN AToM cross-connects."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.L2VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareL2vpnFpActiveAtomResult:
        """Keep hexadecimal identifiers in their printed representation."""
        lines = Lines.from_rows(cli_lines(output))
        header = lines.expect(
            rf"ATOM/Local Cross-connect table, Number of entries:\s*{NUMBER}"
        )
        result = ShowPlatformSoftwareL2vpnFpActiveAtomResult(cross_connects={})
        if header[1]:
            result["number_of_entries"] = int(header[1])
        while lines.rows:
            row = lines.expect(_HEADER)
            entry = _cross_connect(lines, row[2])
            add(result["cross_connects"], row[1], entry, row[0])
        if result.get("number_of_entries") != 0 and not result["cross_connects"]:
            raise ValueError("Missing AToM cross-connects")
        return result
