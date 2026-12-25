"""Parse IOS-XR 'show evpn ethernet-segment detail'."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from .show_evpn_ethernet_segment import Segment, SegmentPort, is_address, segment_row

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_evpn_ethernet_segment_detail import (
        ShowEvpnEthernetSegmentDetailResultWithNulls,
    )

AttributeName = Annotated[str, SchemaDoc("Ethernet segment attribute name.")]
TimerName = Annotated[str, SchemaDoc("Timer name.")]
CarvingField = Annotated[
    str,
    SchemaDoc(
        "Service carving count or list name, such as `elected` or `elected_evis`."
    ),
]
VpwsRole = Annotated[
    str, SchemaDoc("VPWS forwarding role, such as `primary`, `backup` or `non_df`.")
]
NextHopIPv4 = Annotated[str, SchemaDoc("Next-hop IPv4 address.")]
FilterType = Annotated[
    str, SchemaDoc("Split horizon group filter type, such as `mpls` or `srv6`.")
]


class Timer(TypedDict):
    """Configured timer and reported status."""

    seconds: int
    status: NotRequired[str]


class SegmentDetail(Segment):
    """Per-interface segment configuration and election state."""

    attributes: NotRequired[dict[AttributeName, str | int]]
    timers: NotRequired[dict[TimerName, Timer]]
    peers: NotRequired[dict[NeighborAddress, str]]
    peer_updates: NotRequired[dict[NeighborAddress, str]]
    carving: NotRequired[dict[CarvingField, int | list[int]]]
    vpws: NotRequired[dict[VpwsRole, int]]
    remote_labels: NotRequired[dict[NextHopIPv4, int]]
    local_filters: NotRequired[dict[FilterType, int | str]]
    remote_filters: NotRequired[dict[NextHopIPv4, dict[FilterType, int | str]]]


_TEXT = {
    "ES to BGP Gates": "bgp_gates",
    "ES to L2FIB Gates": "l2fib_gates",
    "Interface name": "interface_name",
    "Interface MAC": "interface_mac",
    "IfHandle": "if_handle",
    "State": "state",
    "Redundancy": "redundancy",
    "Source MAC": "source_mac",
    "Operational": "operational_topology",
    "Configured": "configured_topology",
    "Primary Services": "primary_services",
    "Secondary Services": "secondary_services",
    "MAC Flushing mode": "mac_flushing_mode",
    "Value": "esi_value",
    "ES Import RT": "es_import_rt",
    "Service Carving": "service_carving",
    "Multicast": "multicast",
    "Convergence": "convergence",
    "Tracked Nexthop": "tracked_nexthop",
    "Mode": "synchronization_mode",
    "Access signal mode": "access_signal_mode",
    "MAC Flush msg": "mac_flush_message",
}
_NUMBERS = {
    "ESI ID": "esi_id",
    "Local SHG label": "local_shg_label",
    "Remote SHG labels": "remote_shg_label_count",
    "Remote SHG filters": "remote_shg_filter_count",
}
_TIMERS = {"Peering", "Recovery", "Carving", "Flushagain", "HRW Reset", "Revert"}
_COUNTS = {"Bridge ports", "Elected", "Not Elected", "Forwarders", "Permanent"}
_SERVICES = {
    "I-Sid NE": "not_elected_isids",
    "I-Sid E": "elected_isids",
    "EVI E": "elected_evis",
    "EVI NE": "not_elected_evis",
}


def _timer(entry: SegmentDetail, name: str, value: str) -> None:
    match = re.fullmatch(r"(\d+) sec(?: \[([^\]]+)\])?", value)
    if not match:
        raise ValueError(value)
    timer: Timer = {"seconds": int(match[1])}
    if match[2]:
        timer["status"] = match[2]
    entry.setdefault("timers", {})[name.lower().replace(" ", "_")] = timer


def _peering(entry: SegmentDetail, value: str) -> None:
    if count := re.fullmatch(r"(\d+) Nexthops", value):
        entry.setdefault("attributes", {})["nexthop_count"] = int(count[1])
        return
    for peer in value.split():
        match = re.fullmatch(rf"({IPV4_ADDRESS})\[([^\]]+)\]", peer)
        if not match:
            raise ValueError(value)
        peers = entry.setdefault("peers", {})
        if match[1] in peers:
            raise ValueError(f"Repeated peer: {peer}")
        peers[match[1]] = match[2]


SEGMENT_FIELDS = {
    *_TEXT,
    *_NUMBERS,
    *_COUNTS,
    *_SERVICES,
    "ESI type",
    "Peering Details",
    "Primary",
    "Backup",
    "Non-DF",
    *(f"{name} timer" for name in _TIMERS),
}


def segment_attribute(entry: SegmentDetail, key: str, value: str) -> None:
    """Apply a recognized detail field."""
    if key in _TEXT:
        if key == "Interface name":
            value = canonical_interface_name(value, os=OS.CISCO_IOSXR)
        entry.setdefault("attributes", {})[_TEXT[key]] = value
    elif key in _NUMBERS:
        entry.setdefault("attributes", {})[_NUMBERS[key]] = int(value)
    elif key == "ESI type":
        entry.setdefault("attributes", {})["esi_type"] = (
            int(value) if value.isdigit() else value
        )
    elif key == "Peering Details":
        _peering(entry, value)
    elif key.endswith(" timer") and key[:-6] in _TIMERS:
        _timer(entry, key[:-6], value)
    elif key in _COUNTS:
        entry.setdefault("carving", {})[key.lower().replace(" ", "_")] = int(value)
    elif key in _SERVICES:
        entry.setdefault("carving", {})[_SERVICES[key]] = [
            int(x) for x in value.split(",")
        ]
    elif key in {"Primary", "Backup", "Non-DF"}:
        entry.setdefault("vpws", {})[key.lower().replace("-", "_")] = int(value)


def add_filter(entry: SegmentDetail, line: str) -> None:
    """Read a local or remote split horizon filter."""
    match = re.fullmatch(rf"\((\S+)\)\s+(\S+)(?:\s+: nexthop ({IPV4_ADDRESS}))?", line)
    if not match:
        raise ValueError(line)
    kind, value, hop = match.groups()
    if value.lower() in {"none", "-", "n/a"}:
        return
    filters = (
        entry.setdefault("remote_filters", {}).setdefault(hop, {})
        if hop
        else entry.setdefault("local_filters", {})
    )
    if kind in filters:
        raise ValueError(f"Repeated SHG filter: {line}")
    filters[kind] = int(value) if value.isdigit() else value


def _continuation(entry: SegmentDetail, line: str) -> None:
    if is_address(line):
        entry["nexthops"].append(line)
    elif peer := re.fullmatch(rf"({IPV4_ADDRESS})\s+\[([^\]]+)\]", line):
        ip, info = peer.groups()
        if info.startswith("SCT: "):
            peers = entry.setdefault("peer_updates", {})
            info = info[5:]
        else:
            peers = entry.setdefault("peers", {})
        if ip in peers:
            raise ValueError(f"Repeated peer: {line}")
        peers[ip] = info
    elif label := re.fullmatch(rf"(\d+)\s+: nexthop ({IPV4_ADDRESS})", line):
        labels = entry.setdefault("remote_labels", {})
        if label[2] in labels:
            raise ValueError(f"Repeated remote label: {line}")
        labels[label[2]] = int(label[1])
    elif re.match(rf"^(?:{IPV4_ADDRESS}\s+\[|\d+\s+: nexthop)", line):
        raise ValueError(line)
    else:
        key, _, value = line.partition(":")
        if value.strip().lower() not in {"", "n/a", "none", "-"}:
            segment_attribute(entry, key.strip(), value.strip())


def parse_segments(output: str) -> dict[SegmentPort, SegmentDetail]:
    """Read the detail blocks shared by both service-carving views."""
    rows: dict[SegmentPort, SegmentDetail] = {}
    current: SegmentDetail | None = None
    in_filters = False
    for raw in output.splitlines():
        line = raw.strip()
        if row := segment_row(line):
            port, base = row
            if port in rows:
                raise ValueError(f"Repeated segment: {port}")
            in_filters = False
            current = SegmentDetail(**base)
            rows[port] = current
        elif current is not None:
            if in_filters and line.startswith("("):
                add_filter(current, line)
            else:
                if line.startswith(("Local SHG filters", "Remote SHG filters")):
                    in_filters = True
                _continuation(current, line)
    if not rows and "Ethernet Segment Id" not in output:
        raise ValueError("Missing segment table")
    return rows


@register(OS.CISCO_IOSXR, r"show evpn ethernet-segment esi (?P<esi>\S+) detail")
@register(OS.CISCO_IOSXR, "show evpn ethernet-segment detail")
class ShowEvpnEthernetSegmentDetailParser(
    BaseParser[
        dict[SegmentPort, SegmentDetail], "ShowEvpnEthernetSegmentDetailResultWithNulls"
    ]
):
    """Parse evpn ethernet-segment detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> dict[SegmentPort, SegmentDetail]:
        """Extract evpn ethernet-segment detail data."""
        return parse_segments(output)
