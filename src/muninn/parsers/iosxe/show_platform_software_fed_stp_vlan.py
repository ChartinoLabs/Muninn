"""Parse IOS-XE FED spanning tree VLAN state."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._fed_l2 import MODE, MODE_DOC, SWITCH, SWITCH_DOC, entry
from ._fed_punt import report
from ._fields import CELL, add
from ._timing import interface

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_stp_vlan import (
        ShowPlatformSoftwareFedStpVlanResultWithNulls,
    )


class Port(TypedDict, total=False):
    """Software and hardware spanning tree states for one port."""

    pvlan_mode: str
    stp_state: str
    stp_state_hw: str
    vtp_pruned: bool
    untagged: bool
    ingress: str
    egress: str
    ingress_hw: str
    egress_hw: str
    gid: str
    mac_learn: str


class ShowPlatformSoftwareFedStpVlanResult(TypedDict):
    """Interface states and the hardware flood list."""

    interfaces: dict[InterfaceName, Port]
    hw_flood_list: NotRequired[list[str]]


_COMPACT = "Interface pvlan_mode stp_state vtp pruned Untagged Ingress Egress"
_EXTENDED = (
    "Interface pvlan_mode stp_state stp_state(HW) vtp pruned Untagged "
    "Ingress(HW) Egress(HW) GID Mac learn"
)
_HEADERS = {
    _COMPACT: "pvlan_mode stp_state vtp_pruned untagged ingress egress",
    _EXTENDED: "pvlan_mode stp_state stp_state_hw vtp_pruned untagged ingress_hw "
    "egress_hw gid mac_learn",
}


def _port(line: str, keys: str, ends: list[int]) -> tuple[str, Port]:
    # Full-width names can run into pvlan_mode. All columns are right-aligned.
    match = re.match(rf"({INTERFACE_NAME})(?=\s|[a-zA-Z])", line)
    if not match:
        raise ValueError(f"Invalid STP interface: {line}")
    tail = line[match.end() :]
    cells = re.findall(CELL, tail)
    if len(cells) < len(ends):
        if len(cells) < 2 or "  " not in tail:
            raise ValueError(f"Incomplete STP row: {line}")
        cells = [""] * len(ends)
        start = offset = 0
        for word in re.finditer(CELL, tail):
            if start == len(ends):
                raise ValueError(f"Misaligned STP row: {line}")
            end = word.end() + offset
            # Shorter interface spellings can leave extra padding before the mode.
            if start == 0 and end < ends[1]:
                index = 0
            else:
                index = min(
                    range(start, len(ends)), key=lambda i, end=end: abs(ends[i] - end)
                )
            cells[index] = word[0]
            # A shorter state or placeholder can shift the rest of a sparse row.
            start = index + 1
            offset = ends[index] - word.end()
    return interface(match[1]), entry(Port, keys, cells, line)


def _flood_list(line: str) -> list[str]:
    ports = []
    for name in line.split(",") if line else ():
        if not INTERFACE_NAME_RE.fullmatch(name.strip()):
            raise ValueError(f"Invalid HW flood list: {line}")
        ports.append(interface(name.strip()))
    return ports


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"stp-vlan (?P<vlan>\d+)",
    doc_template=SWITCH_DOC + "stp-vlan <vlan>",
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"stp-vlan (?P<vlan>\d+)",
    doc_template=MODE_DOC + "stp-vlan <vlan>",
)
class ShowPlatformSoftwareFedStpVlanParser(
    BaseParser[
        ShowPlatformSoftwareFedStpVlanResult,
        "ShowPlatformSoftwareFedStpVlanResultWithNulls",
    ]
):
    """Parse FED spanning tree VLAN state."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.STP, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedStpVlanResult:
        """Read spanning tree VLAN state."""
        lines = report(output)
        header = lines.rows.popleft()
        keys = _HEADERS.get(" ".join(header.split()))
        if not keys:
            raise ValueError(f"Invalid STP header: {header}")
        ends = [
            col.end() - len("Interface")
            for col in re.finditer(r"vtp pruned|Mac learn|\S+", header)
        ][1:]
        ports: dict[str, Port] = {}
        while lines.rows and not lines.next_line.startswith("HW flood list:"):
            line = lines.rows.popleft()
            if INTERFACE_NAME_RE.fullmatch(line) and lines.rows:
                line += " " + lines.rows.popleft()
            name, port = _port(line, keys, ends)
            add(ports, name, port, line)
        if not ports:
            raise ValueError("Missing STP ports")
        result = ShowPlatformSoftwareFedStpVlanResult(interfaces=ports)
        if flood := lines.take(r"HW flood list:\s*:\s*(.*)"):
            result["hw_flood_list"] = _flood_list(lines.comma_list(flood[1]))
        lines.finish()
        return result
