"""Parse IOS-XE 'show l2vpn evpn all-active-mh summary' output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import add, interface, lines, present
from muninn.parsers.iosxe._l2vpn import match_columns
from muninn.parsers.iosxe._mpls import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe.show_l2vpn_evpn_ethernet_segment import ESI
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_all_active_mh_summary import (
        ShowL2vpnEvpnAllActiveMhSummaryResultWithNulls,
    )


class Neighbor(TypedDict):
    """BGP session details, with either a state or a received prefix count."""

    up_down: NotRequired[str]
    state: NotRequired[str]
    prefixes_received: NotRequired[int]
    source_interface: NotRequired[str]


class Bgp(TypedDict):
    """Local BGP information and neighbors, or the reported BGP status."""

    router_id: NotRequired[str]
    asn: NotRequired[str]
    neighbors: NotRequired[dict[NeighborAddress, Neighbor]]
    status: NotRequired[str]


class Segment(TypedDict):
    """Ethernet segment on a port-channel."""

    esi: NotRequired[str]
    state: NotRequired[str]


class ShowL2vpnEvpnAllActiveMhSummaryResult(TypedDict):
    """BGP summary, reported totals, and multihoming interfaces."""

    bgp: NotRequired[Bgp]
    total_port_channel_count: NotRequired[int]
    total_vlan_count: NotRequired[int]
    total_mac_count: NotRequired[int]
    interfaces: NotRequired[dict[InterfaceName, Segment]]


_LOCAL = re.compile(
    rf"Local BGP RouterID\s*:\s*({IPV4_ADDRESS}|{PLACEHOLDER}),\s*"
    rf"ASN\s*:\s*(\d+(?:\.\d+)?|{PLACEHOLDER})"
)
_NEIGHBOR = re.compile(
    rf"Neighbor IP\s*:\s*({IPV4_ADDRESS})"
    r"(?:,\s*Up/Down\s*:\s*([^,]*))?"
    r"(?:,\s*State/PfxRcd\s*:\s*([^,]*))?"
    rf"(?:,\s*Source Interface\s*:\s*({INTERFACE_NAME}|{PLACEHOLDER})?)?"
)
_COUNT = re.compile(rf"Total (Port-Channel|VLAN|MAC) Count\s*:\s*{NUMBER}")
_SEGMENT = re.compile(rf"({INTERFACE_NAME})\s+({ESI}|{PLACEHOLDER})(?:\s+(.+))?")


def _bgp(line: str) -> Bgp:
    if line.startswith("BGP is "):
        status = line.removeprefix("BGP is ").strip()
        return {"status": status} if present(status) else {}
    match = _LOCAL.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid local BGP summary: {line}")
    bgp = Bgp()
    if present(match[1]):
        bgp["router_id"] = match[1]
    if present(match[2]):
        bgp["asn"] = match[2]
    return bgp


def _neighbor(bgp: Bgp, match: re.Match[str]) -> None:
    address, up_down, value, source = (s.strip() for s in match.groups(""))
    entry = Neighbor()
    if present(up_down):
        entry["up_down"] = up_down
    if value.isdecimal():
        entry["prefixes_received"] = int(value)
    elif present(value):
        entry["state"] = value
    if present(source):
        entry["source_interface"] = interface(source)
    add(bgp.setdefault("neighbors", {}), address, entry, match[0])


def _interfaces(rows: Iterator[str]) -> dict[str, Segment]:
    divider = next(rows, "")
    if not re.fullmatch(r"-+\s+-+\s+-+", divider):
        raise ValueError(f"Invalid interface table divider: {divider}")
    interfaces: dict[str, Segment] = {}
    starts = [m.start() for m in re.finditer("-+", divider)]
    for line in rows:
        if len(line) >= starts[1] - 1 and INTERFACE_NAME_RE.fullmatch(line):
            line += " " + next(rows, "")
        elif re.fullmatch(ESI, line[starts[1] :]):
            # With no state, a full interface and its ESI can form one token.
            line = line[: starts[1]] + " " + line[starts[1] :]
        match = match_columns(_SEGMENT, line, starts)
        entry = Segment()
        if present(match[2]):
            entry["esi"] = match[2]
        if match[3] and present(match[3]):
            entry["state"] = match[3]
        add(interfaces, interface(match[1]), entry, line)
    return interfaces


@register(OS.CISCO_IOSXE, "show l2vpn evpn all-active-mh summary")
class ShowL2vpnEvpnAllActiveMhSummaryParser(
    BaseParser[
        ShowL2vpnEvpnAllActiveMhSummaryResult,
        "ShowL2vpnEvpnAllActiveMhSummaryResultWithNulls",
    ]
):
    """Parse all-active multihoming status and BGP information."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.BGP})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnEvpnAllActiveMhSummaryResult:
        """Keep the printed totals even when the interface table is empty."""
        rows = lines(output)
        bgp = Bgp()
        result: dict[str, object] = {}
        for line in rows:
            if line.split() == ["Interface", "ESI", "State"]:
                result["interfaces"] = _interfaces(rows)
                break
            if line.startswith(("Local BGP ", "BGP is ")):
                bgp = _bgp(line)
                add(result, "bgp", bgp, line)
            elif match := _NEIGHBOR.fullmatch(line):
                result.setdefault("bgp", bgp)
                _neighbor(bgp, match)
            elif count := _COUNT.fullmatch(line):
                name = count[1].lower().replace("-", "_")
                value = int(count[2]) if count[2] else None
                add(result, f"total_{name}_count", value, line)
            else:
                raise ValueError(f"Invalid multihoming summary row: {line}")
        if not bgp:
            result.pop("bgp", None)
        result = {k: v for k, v in result.items() if v is not None}
        if not result or result == {"interfaces": {}}:
            raise ValueError("Missing multihoming summary data")
        return cast(ShowL2vpnEvpnAllActiveMhSummaryResult, result)
