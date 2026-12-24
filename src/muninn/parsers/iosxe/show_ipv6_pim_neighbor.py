"""Parse IOS-XE IPv6 PIM neighbor tables and interface reports."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import unfold_flags
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_pim_neighbor import (
        ShowIpv6PimNeighborResultWithNulls,
    )


class PimNeighbor(TypedDict):
    """IPv6 peer timers, election information, and optional interface detail."""

    uptime: str
    expires: str
    dr_priority: int
    capabilities: NotRequired[list[str]]
    is_dr: NotRequired[bool]
    mode: NotRequired[str]
    bsr_priority: NotRequired[int]
    hello_interval_seconds: NotRequired[int]
    neighbor_interface: NotRequired[str]
    neighbor_state: NotRequired[str]


class ShowIpv6PimNeighborResult(TypedDict):
    """PIM peers by local interface and IPv6 address."""

    neighbors: dict[LocalInterface, dict[NeighborAddress, PimNeighbor]]


_ADDRESS = r"[\da-fA-F.]*:[\da-fA-F:.]+"
_ROW = re.compile(rf"({_ADDRESS}) ({INTERFACE_NAME}) (\S+) (\S+) (.+?)( DR)? (\d+)")
_DETAIL = re.compile(
    rf"Neighbor Address: ({_ADDRESS})\nUptime: (\S+)\nExpires: (\S+)\n"
    r"Mode: (.+)\nDR Priority: (\d+)\nBSR Priority: (\d+)\n"
    r"Hello Interval: (\d+) seconds\n"
    rf"(?:Neighbor Interface: ({INTERFACE_NAME})\n)?Neighbor State: (.+)"
)


def _detail(block: str) -> tuple[str, PimNeighbor]:
    match = _DETAIL.fullmatch(block)
    if not match:
        raise ValueError(f"Invalid PIM neighbor: {block}")
    address, uptime, expires, mode, dr, bsr, hello, interface, state = match.groups()
    peer = PimNeighbor(
        uptime=uptime,
        expires=expires,
        mode=mode,
        dr_priority=int(dr),
        bsr_priority=int(bsr),
        hello_interval_seconds=int(hello),
        neighbor_state=state,
    )
    if interface:
        peer["neighbor_interface"] = canonical_interface_name(
            interface, os=OS.CISCO_IOSXE
        )
    return address, peer


def _row(line: str) -> tuple[str, str, PimNeighbor]:
    match = _ROW.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid PIM neighbor: {line}")
    address, interface, uptime, expires, flags, dr, priority = match.groups()
    peer = PimNeighbor(
        uptime=uptime,
        expires=expires,
        capabilities=flags.split(),
        dr_priority=int(priority),
    )
    if dr:
        peer["is_dr"] = True
    return interface, address, peer


@register(OS.CISCO_IOS, "show ipv6 pim neighbor")
@register(OS.CISCO_IOS, r"show ipv6 pim vrf (?P<vrf>\S+) neighbor")
@register(OS.CISCO_IOSXE, "show ipv6 pim neighbor")
@register(OS.CISCO_IOSXE, r"show ipv6 pim vrf (?P<vrf>\S+) neighbor")
@register(
    OS.CISCO_IOSXE, rf"show ipv6 pim neighbor (?P<interface>{INTERFACE_ARGUMENT})"
)
class ShowIpv6PimNeighborParser(
    BaseParser[ShowIpv6PimNeighborResult, "ShowIpv6PimNeighborResultWithNulls"]
):
    """Parse show ipv6 pim neighbor."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6PimNeighborResult:
        """Read table rows or labeled blocks for one interface."""
        neighbors: dict[str, dict[str, PimNeighbor]] = {}
        lines = unfold_flags(
            output, heading="Neighbor Address Interface ", column="Mode"
        )
        for index, line in enumerate(lines):
            if line == "Neighbor Address Interface Uptime Expires Mode DR pri":
                interface = ""
                rows = lines[index + 1 :]
                break
            if match := re.fullmatch(
                rf"PIM Neighbor Table for Interface: ({INTERFACE_NAME})", line
            ):
                interface = match[1]
                body = SEPARATOR_DASH_RE.sub("", "\n".join(lines[index + 1 :])).strip()
                if not body:
                    return {
                        "neighbors": {
                            canonical_interface_name(interface, os=OS.CISCO_IOSXE): {}
                        }
                    }
                rows = re.split(r"\n(?=Neighbor Address:)", body)
                break
        else:
            raise ValueError("Missing PIM neighbor table")
        for row in rows:
            if interface:
                name = interface
                address, peer = _detail(row)
            else:
                name, address, peer = _row(row)
            peers = neighbors.setdefault(
                canonical_interface_name(name, os=OS.CISCO_IOSXE), {}
            )
            if address in peers:
                raise ValueError(f"Duplicate PIM neighbor: {row}")
            peers[address] = peer
        if not neighbors:
            raise ValueError("No PIM neighbors found")
        return {"neighbors": neighbors}
