"""Parse IOS-XE 'show l2vpn evpn esi-mlag summary' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._evpn import (
    Fields,
    add,
    cells,
    interface,
    present,
    read_field,
)
from muninn.parsers.iosxe._l2vpn import interface_row
from muninn.parsers.iosxe._mpls import PLACEHOLDER, MplsLines
from muninn.parsers.iosxe.show_l2vpn_evpn_ethernet_segment import ESI
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_esi_mlag_summary import (
        ShowL2vpnEvpnEsiMlagSummaryResultWithNulls,
    )


class Neighbor(TypedDict):
    """BGP session timer, state or received prefix count, and source interface."""

    up_down: NotRequired[str]
    state_pfxrcd: NotRequired[int | str]
    source_interface: NotRequired[str]


class Segment(TypedDict):
    """Ethernet segment and state on a port channel."""

    esi: NotRequired[str]
    state: NotRequired[str]


class ShowL2vpnEvpnEsiMlagSummaryResult(TypedDict):
    """BGP status, ESI-MLAG totals, and port channels."""

    bgp_status: NotRequired[str]
    router_id: NotRequired[str]
    local_as: NotRequired[str]
    neighbors: NotRequired[dict[NeighborAddress, Neighbor]]
    total_port_channel_count: NotRequired[int]
    total_vlan_count: NotRequired[int]
    total_mac_count: NotRequired[int]
    interfaces: NotRequired[dict[InterfaceName, Segment]]


_TOTALS: Fields = {
    "Total Port-Channel Count": ("total_port_channel_count", int),
    "Total VLAN Count": ("total_vlan_count", int),
    "Total MAC Count": ("total_mac_count", int),
}


def _neighbor(row: re.Match[str]) -> Neighbor:
    entry = Neighbor()
    if present(row[2]):
        entry["up_down"] = row[2]
    if present(row[3]):
        entry["state_pfxrcd"] = int(row[3]) if row[3].isdecimal() else row[3]
    if row[4] and present(row[4]):
        entry["source_interface"] = interface(row[4])
    return entry


def _bgp(rows: MplsLines, result: ShowL2vpnEvpnEsiMlagSummaryResult) -> None:
    if status := rows.accept("BGP is (.+)"):
        result["bgp_status"] = status[1]
        return
    if local := rows.accept(r"Local BGP RouterID\s*:\s*(\S+), ASN\s*:\s*(\S+)"):
        if present(local[1]):
            result["router_id"] = local[1]
        if present(local[2]):
            result["local_as"] = local[2]
    while remote := rows.accept(
        r"Neighbor IP\s*:\s*(\S+), Up/Down\s*:\s*(\S+), "
        r"State/PfxRcd\s*:\s*([^,]+)(?:, Source Interface\s*:\s*(.*))?"
    ):
        add(result.setdefault("neighbors", {}), remote[1], _neighbor(remote), remote[0])


@register(OS.CISCO_IOSXE, "show l2vpn evpn esi-mlag summary")
class ShowL2vpnEvpnEsiMlagSummaryParser(
    BaseParser[
        ShowL2vpnEvpnEsiMlagSummaryResult, "ShowL2vpnEvpnEsiMlagSummaryResultWithNulls"
    ]
):
    """Parse ESI-MLAG status and counts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.L2VPN, ParserTag.LAG, ParserTag.BGP}
    )

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnEvpnEsiMlagSummaryResult:
        """Read ESI-MLAG status and counts."""
        rows = MplsLines(command_body(output, r"sh(?:ow)? l2vpn evpn esi-mlag summary"))
        result = ShowL2vpnEvpnEsiMlagSummaryResult()
        _bgp(rows, result)
        while total := rows.accept(r"(Total .+?)\s*:\s*(\S+)"):
            read_field(
                cast(dict[str, object], result), _TOTALS, f"{total[1]}: {total[2]}"
            )
        if result and not rows.line:
            return result
        rows.take(r"Interface\s+ESI\s+State")
        divider = rows.take(r"-+\s+-+\s+-+")
        starts = [m.start() for m in re.finditer("-+", divider[0])]
        result["interfaces"] = {}
        while rows.line:
            row = interface_row(rows, starts)
            match = re.fullmatch(rf"(\S+)\s+({ESI}|{PLACEHOLDER})\s+(.+)", row)
            if match and match.start(2) < starts[2]:
                port, esi, state = match.groups()
            else:
                port, esi, state = cells(row, starts)
            if not INTERFACE_NAME_RE.fullmatch(port) or (
                present(esi) and not re.fullmatch(ESI, esi)
            ):
                raise ValueError(f"Invalid ESI-MLAG interface: {row}")
            entry = Segment()
            if present(esi):
                entry["esi"] = esi
            if present(state):
                entry["state"] = state
            add(result["interfaces"], interface(port), entry, row)
        if result == {"interfaces": {}}:
            raise ValueError("No ESI-MLAG summary data")
        return result
