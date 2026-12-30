"""Parse IOS-XE 'show l2vpn evpn ethernet-segment' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import (
    Esi,
    add,
    cells,
    interface,
    lines,
    present,
    table_rows,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_ethernet_segment import (
        ShowL2vpnEvpnEthernetSegmentResultWithNulls,
    )

ESI = r"[\da-fA-F]{4}(?:\.[\da-fA-F]{4}){4}"


class EthernetSegment(TypedDict):
    """Redundancy and forwarding settings for an Ethernet segment."""

    port: NotRequired[str]
    redundancy_mode: NotRequired[str]
    df_time: NotRequired[int]
    sh_label: NotRequired[int]


class ShowL2vpnEvpnEthernetSegmentResult(TypedDict):
    """Ethernet segments by ESI."""

    ethernet_segments: dict[Esi, EthernetSegment]


def _segment(line: str, starts: list[int]) -> tuple[str, EthernetSegment]:
    # Full rows can expand or contract with the length of the mode. A blank
    # port or timer needs column offsets so a multiword mode stays together.
    match = re.fullmatch(rf"({ESI})\s+(\S+)\s+(.+?)\s+(\S+)\s+(\S+)", line)
    if (
        match
        and match.start(2) < starts[2]
        and (match[4].isdecimal() or not present(match[4]))
    ):
        esi, port, mode, time, label = match.groups()
    else:
        esi, port, mode, time, label = cells(line, starts)
    if not re.fullmatch(ESI, esi) or len(port.split()) > 1:
        raise ValueError(f"Invalid Ethernet segment: {line}")
    entry = EthernetSegment()
    if present(port):
        entry["port"] = interface(port)
    if present(mode):
        entry["redundancy_mode"] = mode
    try:
        if present(time):
            entry["df_time"] = int(time)
        if present(label):
            entry["sh_label"] = int(label)
    except ValueError as exc:
        raise ValueError(f"Invalid Ethernet segment: {line}") from exc
    return esi, entry


@register(OS.CISCO_IOSXE, "show l2vpn evpn ethernet-segment")
class ShowL2vpnEvpnEthernetSegmentParser(
    BaseParser[
        ShowL2vpnEvpnEthernetSegmentResult,
        "ShowL2vpnEvpnEthernetSegmentResultWithNulls",
    ]
):
    """Parse EVPN Ethernet segment rows."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnEvpnEthernetSegmentResult:
        """Read the Ethernet segment table."""
        rows = lines(output, aligned=True)
        header = next(rows, "")
        # Older releases spell the heading "Redundency Mode".
        if not re.fullmatch(
            r"ESI\s+Port\s+Redund[ae]ncy Mode\s+DF Time\s+SH Label", header.strip()
        ):
            raise ValueError("Missing Ethernet segment header")
        segments: dict[str, EthernetSegment] = {}
        starts = [header.index(key) for key in ("ESI", "Port", "Redund", "DF", "SH")]
        for line in table_rows(rows, starts[2]):
            esi, entry = _segment(line, starts)
            add(segments, esi, entry, line)
        if not segments:
            raise ValueError("No Ethernet segments")
        return {"ethernet_segments": segments}
