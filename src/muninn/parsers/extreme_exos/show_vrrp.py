"""Parse Extreme EXOS 'show vrrp' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.extreme_exos._exos_fields import (
    boolean,
    fields,
    heading,
    insert,
    lines,
)
from muninn.patterns import IPV4_ADDRESS_RE, MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.extreme_exos.show_vrrp import ShowVrrpResultWithNulls

VlanName = Annotated[str, SchemaDoc("VLAN name.")]
VirtualRouterId = Annotated[str, SchemaDoc("Virtual router ID as printed.")]


class VirtualRouter(TypedDict):
    """VRRP state, tracking counts, and options."""

    vlan_state: str
    priority: NotRequired[int]
    virtual_ip_address: NotRequired[str]
    state: str
    master_mac_address: NotRequired[str]
    tracked_pings: NotRequired[int]
    tracked_routes: NotRequired[int]
    tracked_vlans: NotRequired[int]
    preempt: NotRequired[bool]
    advert_timer: NotRequired[int]
    fabric_routing: NotRequired[bool]
    group: NotRequired[bool]
    host_mobility: NotRequired[bool]


class ShowVrrpResult(TypedDict):
    """VRRP by VLAN and VRID."""

    vlans: dict[VlanName, dict[VirtualRouterId, VirtualRouter]]
    total_vrs: int


_ROW = re.compile(
    r"(\S+)\((\S+)\)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+"
    rf"(?:({MAC_ADDRESS_COLON}|-+|N/A|unknown|none)\s+)?"
    r"(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(.*)",
    re.I,
)


def _options(row: str, entry: VirtualRouter, tail: str) -> None:
    options = tail.split()
    if len(options) == 3:
        fabric, group, mobility = options
    else:
        fabric, group, mobility = (
            row[80:84].strip(),
            row[84:86].strip(),
            row[86:].strip(),
        )
        if tail.split() != [item for item in (fabric, group, mobility) if item]:
            raise ValueError(f"Invalid VRRP options: {row}")
    if populated(fabric):
        entry["fabric_routing"] = boolean(fabric, row, abbreviated=True)
    if populated(group):
        entry["group"] = boolean(group, row, abbreviated=True)
    if populated(mobility):
        entry["host_mobility"] = boolean(mobility, row, abbreviated=True)


def _router(row: str) -> tuple[str, str, VirtualRouter]:
    match = _ROW.fullmatch(row.strip())
    if not match:
        raise ValueError(f"Invalid VRRP row: {row}")
    counts = {
        "priority": match[4],
        "tracked_pings": match[8],
        "tracked_routes": match[9],
        "tracked_vlans": match[10],
        "advert_timer": match[12],
    }
    entry = cast(VirtualRouter, fields(row, counts, numbers=tuple(counts)))
    entry["vlan_state"] = match[2]
    entry["state"] = match[6]
    if populated(match[5]):
        if not IPV4_ADDRESS_RE.fullmatch(match[5]):
            raise ValueError(f"Invalid virtual IP: {row}")
        entry["virtual_ip_address"] = match[5]
    if populated(match[7]):
        entry["master_mac_address"] = match[7]
    if populated(match[11]):
        entry["preempt"] = boolean(match[11], row, abbreviated=True)
    _options(row, entry, match[13])
    return match[1], match[3], entry


@register(OS.EXTREME_EXOS, "show vrrp")
class ShowVrrpParser(BaseParser[ShowVrrpResult, "ShowVrrpResultWithNulls"]):
    """Parse 'show vrrp'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.FHRP})

    @classmethod
    def parse(cls, output: str) -> ShowVrrpResult:
        """Parse the output of 'show vrrp'."""
        data = heading(
            lines(output),
            "Virtual Master",
            "VLAN Name VRID Pri IP Address State MAC Address TP/TR/TV/P/T /FR/G/HM",
        )
        total = re.fullmatch(r"Total number of VRs\s*:\s*(\d+)", data[-1])
        if not total:
            raise ValueError(f"Invalid VRRP total: {data[-1]}")
        vlans: dict[str, dict[str, VirtualRouter]] = {}
        for row in data[:-1]:
            if row.strip().startswith(("En-Enabled,", "TP-Tracked Pings,", "G-Group,")):
                continue
            vlan, vrid, entry = _router(row)
            insert(vlans.setdefault(vlan, {}), vrid, entry, row)
        if not vlans:
            raise ValueError("Missing VRRP rows")
        return {"vlans": vlans, "total_vrs": int(total[1])}
