"""Parse IOS-XE 'show l2vpn evpn ethernet-segment detail' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import (
    Esi,
    Fields,
    add,
    interface,
    quantity,
    read_field,
    records,
)
from muninn.parsers.iosxe.show_l2vpn_evpn_ethernet_segment import ESI
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_ethernet_segment_detail import (
        ShowL2vpnEvpnEthernetSegmentDetailResultWithNulls,
    )


class SegmentDetail(TypedDict):
    """Forwarder election and route targets of one Ethernet segment."""

    interfaces: NotRequired[list[str]]
    redundancy_mode: NotRequired[str]
    df_election_wait_time_seconds: NotRequired[int]
    split_horizon_label: NotRequired[int]
    state: NotRequired[str]
    encapsulation: NotRequired[str]
    ordinal: NotRequired[int]
    core_isolation: NotRequired[str]
    rd: NotRequired[str]
    export_rts: NotRequired[list[str]]
    forwarder_list: NotRequired[list[str]]


class ShowL2vpnEvpnEthernetSegmentDetailResult(TypedDict):
    """Ethernet segment details by ESI."""

    ethernet_segments: dict[Esi, SegmentDetail]


_FIELDS: Fields = {
    "Interface": ("interfaces", lambda value: [interface(v) for v in value.split()]),
    "Redundancy mode": ("redundancy_mode", str),
    "DF election wait time": ("df_election_wait_time_seconds", quantity("seconds")),
    "Split Horizon label": ("split_horizon_label", int),
    "State": ("state", str),
    "Encapsulation": ("encapsulation", str),
    "Ordinal": ("ordinal", int),
    "Core Isolation": ("core_isolation", str),
    "RD": ("rd", str),
    "Export-RTs": ("export_rts", str.split),
    "Forwarder List": ("forwarder_list", str.split),
}


def _detail(body: list[str]) -> SegmentDetail:
    entry: dict[str, object] = {}
    for line in body:
        if line == "Forwarder List:":
            add(entry, "forwarder_list", [], line)
        else:
            read_field(entry, _FIELDS, line)
    return cast(SegmentDetail, entry)


@register(
    OS.CISCO_IOSXE,
    "show l2vpn evpn ethernet-segment interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) detail",
    doc_template="show l2vpn evpn ethernet-segment interface <interface> detail",
)
@register(OS.CISCO_IOSXE, "show l2vpn evpn ethernet-segment detail")
class ShowL2vpnEvpnEthernetSegmentDetailParser(
    BaseParser[
        ShowL2vpnEvpnEthernetSegmentDetailResult,
        "ShowL2vpnEvpnEthernetSegmentDetailResultWithNulls",
    ]
):
    """Parse EVPN Ethernet segment details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnEvpnEthernetSegmentDetailResult:
        """Read the segment blocks, including wrapped export route targets."""
        segments: dict[str, SegmentDetail] = {}
        prefix = "EVPN Ethernet Segment ID:"
        for header, body in records(output, prefix):
            esi = header.removeprefix(prefix).strip()
            if not re.fullmatch(ESI, esi) or not body:
                raise ValueError(f"Invalid Ethernet segment: {header}")
            add(segments, esi, _detail(body), header)
        return {"ethernet_segments": segments}
