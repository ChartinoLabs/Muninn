"""Parse Extreme EXOS 'show iparp' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated, unwrap_names
from muninn.parsers.extreme_exos._exos_fields import (
    PORT,
    boolean,
    fields,
    heading,
    insert,
    lines,
    number,
    port,
)
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.extreme_exos.show_iparp import ShowIparpResultWithNulls


MacAddress = Annotated[str, SchemaDoc("ARP MAC address including any parentheses.")]


class Binding(TypedDict):
    """ARP binding in a virtual router."""

    age: NotRequired[int | str]
    static: NotRequired[bool]
    vlan: str
    vid: NotRequired[int]
    port: NotRequired[str]


class ShowIparpResult(TypedDict):
    """ARP bindings, statistics, and settings."""

    virtual_routers: dict[VrfName, dict[NeighborAddress, dict[MacAddress, Binding]]]
    dynamic_entries: NotRequired[int]
    static_entries: NotRequired[int]
    pending_entries: NotRequired[int]
    in_request: NotRequired[int]
    in_response: NotRequired[int]
    out_request: NotRequired[int]
    out_response: NotRequired[int]
    failed_requests: NotRequired[int]
    proxy_answered: NotRequired[int]
    rx_error: NotRequired[int]
    dup_ip_addr: NotRequired[str]
    rejected_count: NotRequired[int]
    rejected_ip: NotRequired[str]
    rejected_port: NotRequired[str]
    rejected_interface: NotRequired[str]
    arp_address_check: NotRequired[str]
    arp_refresh: NotRequired[str]
    arp_sender_mac_learning: NotRequired[str]
    timeout_minutes: NotRequired[int]
    configured_timeout_minutes: NotRequired[int]
    current_timeout_minutes: NotRequired[int]
    locktime_milliseconds: NotRequired[int]
    retransmit_time_milliseconds: NotRequired[int]
    reachable_time_milliseconds: NotRequired[int]
    reachable_time_mode: NotRequired[str]
    fast_convergence: NotRequired[str]
    configured_distributed_mode: NotRequired[str]
    current_distributed_mode: NotRequired[str]
    max_entries: NotRequired[int]
    max_pending_entries: NotRequired[int]
    max_proxy_entries: NotRequired[int]
    configured_max_entries: NotRequired[int]
    max_entries_note: NotRequired[str]


_BINDING = re.compile(
    rf"(\S+)\s+({IPV4_ADDRESS})\s+({MAC_ADDRESS_COLON}|\({MAC_ADDRESS_COLON}\))"
    rf"\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(\S+))?"
)
_COUNTS = {
    "Dynamic Entries": "dynamic_entries",
    "Static Entries": "static_entries",
    "Pending Entries": "pending_entries",
    "In Request": "in_request",
    "In Response": "in_response",
    "Out Request": "out_request",
    "Out Response": "out_response",
    "Failed Requests": "failed_requests",
    "Proxy Answered": "proxy_answered",
    "Rx Error": "rx_error",
    "Rejected Count": "rejected_count",
    "Max ARP entries": "max_entries",
    "Max ARP pending entries": "max_pending_entries",
    "Max Entries": "max_entries",
    "Max Pending Entries": "max_pending_entries",
    "Max Proxy Entries": "max_proxy_entries",
}
_LABELS = {
    "Dup IP Addr": "dup_ip_addr",
    "Rejected IP": "rejected_ip",
    "Rejected Port": "rejected_port",
    "Rejected I/F": "rejected_interface",
    "ARP address check": "arp_address_check",
    "ARP refresh": "arp_refresh",
    "ARP Sender-Mac Learning": "arp_sender_mac_learning",
    "Fast Convergence": "fast_convergence",
}
_TIMERS = {
    "Timeout": ("timeout_minutes", "minutes"),
    "Locktime": ("locktime_milliseconds", "milliseconds"),
    "Retransmit Time": ("retransmit_time_milliseconds", "milliseconds"),
    "Reachable Time": ("reachable_time_milliseconds", "milliseconds"),
}


def _binding(match: re.Match[str]) -> Binding:
    entry = Binding(vlan=match[6])
    if populated(match[7]):
        entry["vid"] = number(match[7], match[0])
    if populated(age := match[4]):
        entry["age"] = int(age) if age.isdecimal() else age
    if populated(match[5]):
        entry["static"] = boolean(match[5], match[0])
    if populated(match[8]):
        if not re.fullmatch(PORT, match[8]):
            raise ValueError(f"Invalid port: {match[0]}")
        entry["port"] = port(match[8])
    return entry


def _configured(row: str) -> dict[str, str | int]:
    if match := re.fullmatch(
        r"Timeout\s*:\s+Configured:\s+(\S+) minutes\s+Current:\s+(\S+) minutes", row
    ):
        return fields(
            row,
            {
                "configured_timeout_minutes": match[1],
                "current_timeout_minutes": match[2],
            },
            numbers=("configured_timeout_minutes", "current_timeout_minutes"),
        )
    if match := re.fullmatch(
        r"Distributed mode\s*:\s+Configured:\s+(\S+)\s+Current:\s+(\S+)", row
    ):
        return fields(
            row,
            {
                "configured_distributed_mode": match[1],
                "current_distributed_mode": match[2],
            },
        )
    if match := re.fullmatch(
        r"Max ARP entries\s*:\s+Configured:\s+(\S+)(?: \((.+)\))?", row
    ):
        return fields(
            row,
            {"configured_max_entries": match[1], "max_entries_note": match[2]},
            numbers=("configured_max_entries",),
        )
    raise ValueError(f"Invalid configured ARP setting: {row}")


def _setting(cell: str, row: str) -> dict[str, str | int]:
    label, sep, value = cell.partition(":")
    label, value = label.strip(), value.strip()
    if not sep:
        raise ValueError(f"Invalid ARP setting: {row}")
    if label in _COUNTS:
        key = _COUNTS[label]
        return fields(row, {key: value}, numbers=(key,))
    if label in _LABELS:
        if label in ("Rejected Port", "Rejected I/F"):
            value = port(value)
        return fields(row, {_LABELS[label]: value})
    if label in _TIMERS:
        key, unit = _TIMERS[label]
        if not populated(value):
            return {}
        if match := re.fullmatch(rf"(\S+) {unit}(?: \((.+)\))?", value):
            result = fields(row, {key: match[1]}, numbers=(key,))
            if match[2]:
                if label != "Reachable Time":
                    raise ValueError(f"Unexpected ARP timer suffix: {row}")
                result["reachable_time_mode"] = match[2]
            return result
    raise ValueError(f"Invalid ARP setting: {row}")


def _summary(row: str) -> dict[str, str | int]:
    if "Configured:" in row:
        return _configured(row)
    if row == "ARP Global Settings":
        return {}
    if split := re.search(r"\s{2,}(?=[A-Za-z][\w/-]*(?: [\w/-]+)*\s*:)", row):
        left = _setting(row[: split.start()], row)
        right = _setting(row[split.end() :], row)
        if left.keys() & right.keys():
            raise ValueError(f"Duplicate ARP setting: {row}")
        return left | right
    return _setting(row, row)


@register(OS.EXTREME_EXOS, "show iparp")
class ShowIparpParser(BaseParser[ShowIparpResult, "ShowIparpResultWithNulls"]):
    """Parse 'show iparp'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> ShowIparpResult:
        """Parse the output of 'show iparp'."""
        rows = heading(lines(output), "VR Destination Mac Age Static VLAN VID Port")
        routers: dict[str, dict[str, dict[str, Binding]]] = {}
        summary: dict[str, str | int] = {}
        for row in unwrap_names(rows):
            if match := _BINDING.fullmatch(row):
                bindings = routers.setdefault(match[1], {}).setdefault(match[2], {})
                insert(bindings, match[3], _binding(match), row)
            else:
                for key, value in _summary(row).items():
                    insert(summary, key, value, row)
        if not routers:
            raise ValueError("Missing ARP bindings")
        return {"virtual_routers": routers, **summary}
