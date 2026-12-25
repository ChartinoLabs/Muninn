"""Parse IOS-XE 'show interface <interface> human-readable' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_interfaces import (
    _ARP_RE,
    _COUNTER_PATTERNS,
    _LAST_CLEAR_RE,
    _LAST_IO_RE,
    _QUEUEING_RE,
    CountersEntry,
)
from muninn.parsers.iosxe._columns import MISSING, NUMBER, is_unset
from muninn.parsers.iosxe._fields import cli_lines
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_interface_human_readable import (
        ShowInterfaceHumanReadableResultWithNulls,
    )

_STATUS = re.compile(
    rf"({INTERFACE_NAME}) is (.+?),\s*line protocol is ([^(]+?)(?:\s*\((.+)\))?"
)
_DECIMAL = rf"(?:\d+(?:\.\d+)?|{MISSING})"
_RATE = re.compile(
    rf"({NUMBER}) minute (input|output) rate\s+({_DECIMAL}) mega-bits/sec\s*,"
    rf"\s*({_DECIMAL}) Kpps"
)
_LINK = re.compile(
    rf"([^,]+),\s*(?:(\d+)Mbps|{MISSING}(?:Mbps)?),"
    r"\s*link type is (.+?),\s*media type is (.+)"
)
_FLOW = re.compile(r"output flow-control is (.+?),\s*input flow-control is (.+)")
_HARDWARE = re.compile(
    rf"Hardware is ([^,]+)(?:,\s*address is ({MAC_ADDRESS}|{MISSING})"
    rf"(?:\s*\(bia ({MAC_ADDRESS}|{MISSING})\))?)?"
)
_ENCAP = re.compile(
    rf"Encapsulation ([^,]+)(?:,\s*Vlan ID\s+({NUMBER})\.)?(?:,\s*loopback (.+))?"
)
_MTU = re.compile(
    rf"MTU ({NUMBER}) bytes,\s*BW ({NUMBER}) Kbit/sec,\s*DLY ({NUMBER}) usec,?"
)
_RATIO = rf"(?:\d+/\d+|{MISSING})"
_LOAD = re.compile(rf"reliability ({_RATIO}),\s*txload ({_RATIO}),\s*rxload ({_RATIO})")
_INPUT = re.compile(
    rf"Input queue:\s*({NUMBER})/({NUMBER})/({NUMBER})/({NUMBER})\s*"
    rf"\(size/max/drops/flushes\);\s*Total output drops:\s*({NUMBER})"
)
_OUTPUT = re.compile(rf"Output queue:\s*({NUMBER})/({NUMBER})\s*\(size/max\)")
_THOUSANDS = re.compile(r"(?<=\d),(?=\d{3}(?:,|\s))")
# Keep the shared counter labels and capture indices when a count is absent.
_COUNTERS = [
    (re.compile(pattern.pattern.replace(r"(\d+)", rf"({NUMBER})")), keys)
    for pattern, keys in _COUNTER_PATTERNS
]


class OutputQueueEntry(TypedDict, total=False):
    """Reported queue size and limit."""

    size: int
    max: int


class InputQueueEntry(OutputQueueEntry, total=False):
    """Size, limit, and loss counters for the input queue."""

    drops: int
    flushes: int


class HumanReadableInterface(TypedDict, total=False):
    """Interface details with rates in the units used by human-readable output."""

    status: str
    line_protocol: str
    line_protocol_reason: str
    hardware: str
    address: str
    bia: str
    mtu: int
    bandwidth_kbps: int
    delay_usec: int
    reliability: str
    txload: str
    rxload: str
    encapsulation: str
    vlan_id: int
    loopback_set: bool
    keepalive_status: str
    duplex: str
    speed_mbps: int
    link_type: str
    media_type: str
    output_flow_control: str
    input_flow_control: str
    arp_type: str
    arp_timeout: str
    last_input: str
    last_output: str
    output_hang: str
    last_clearing: str
    input_queue: InputQueueEntry
    total_output_drops: int
    queueing_strategy: str
    output_queue: OutputQueueEntry
    rate_interval_minutes: int
    input_rate_mbps: float
    input_rate_kpps: float
    output_rate_mbps: float
    output_rate_kpps: float
    counters: CountersEntry


class ShowInterfaceHumanReadableResult(TypedDict):
    """Human-readable interface statistics keyed by interface name."""

    interfaces: dict[InterfaceName, HumanReadableInterface]


def _numbers(**values: str) -> dict[str, int]:
    return {key: int(value) for key, value in values.items() if value.isdecimal()}


def _settings(line: str) -> dict:
    if m := _HARDWARE.fullmatch(line):
        return {"hardware": m[1], "address": m[2], "bia": m[3]}
    if m := _MTU.fullmatch(line):
        return _numbers(mtu=m[1], bandwidth_kbps=m[2], delay_usec=m[3])
    if m := _LOAD.fullmatch(line):
        return {"reliability": m[1], "txload": m[2], "rxload": m[3]}
    if m := _ENCAP.fullmatch(line):
        fields: dict = {"encapsulation": m[1]}
        if m[2] and m[2].isdecimal():
            fields["vlan_id"] = int(m[2])
        if m[3] in ("set", "not set"):
            fields["loopback_set"] = m[3] == "set"
        elif m[3] and not is_unset(m[3]):
            raise ValueError(f"Invalid loopback setting: {line}")
        return fields
    if m := _LINK.fullmatch(line):
        return {
            "duplex": m[1],
            "speed_mbps": int(m[2]) if m[2] else None,
            "link_type": m[3],
            "media_type": m[4],
        }
    if line.startswith("Keepalive "):
        return {"keepalive_status": line.removeprefix("Keepalive ")}
    raise ValueError(f"Invalid interface setting: {line}")


_TEXT_FIELDS = (
    (_FLOW, ("output_flow_control", "input_flow_control")),
    (_ARP_RE, ("arp_type", "arp_timeout")),
    (_LAST_IO_RE, ("last_input", "last_output", "output_hang")),
    (_LAST_CLEAR_RE, ("last_clearing",)),
    (_QUEUEING_RE, ("queueing_strategy",)),
)


def _read_line(line: str, entry: dict) -> dict | None:
    if rate := _RATE.fullmatch(line):
        interval, direction, mbps, kpps = rate.groups()
        if interval.isdecimal() and entry.setdefault(
            "rate_interval_minutes", int(interval)
        ) != int(interval):
            raise ValueError(f"Conflicting rate interval: {line}")
        return {
            f"{direction}_rate_{unit}": float(value)
            for unit, value in (("mbps", mbps), ("kpps", kpps))
            if not is_unset(value)
        }
    if m := _INPUT.fullmatch(line):
        return {
            "input_queue": _numbers(size=m[1], max=m[2], drops=m[3], flushes=m[4]),
            **_numbers(total_output_drops=m[5]),
        }
    if m := _OUTPUT.fullmatch(line):
        return {"output_queue": _numbers(size=m[1], max=m[2])}
    if (
        line.startswith(
            ("Hardware ", "MTU ", "reliability ", "Encapsulation ", "Keepalive ")
        )
        or "link type is " in line
    ):
        return _settings(line)
    for pattern, labels in _TEXT_FIELDS:
        if match := pattern.fullmatch(line):
            return dict(zip(labels, match.groups(), strict=True))
    return None


def _counts(line: str) -> dict:
    raw = _THOUSANDS.sub("", line)
    for pattern, keys in _COUNTERS:
        if match := pattern.fullmatch(raw):
            return {
                key: int(match[idx])
                for idx, key in keys
                if match[idx] and match[idx].isdecimal()
            }
    raise ValueError(f"Invalid interface row: {line}")


@register(
    OS.CISCO_IOSXE,
    rf"show interface (?P<interface>{INTERFACE_ARGUMENT}) human-readable",
    doc_template="show interface <interface> human-readable",
)
class ShowInterfaceHumanReadableParser(
    BaseParser[
        ShowInterfaceHumanReadableResult, "ShowInterfaceHumanReadableResultWithNulls"
    ]
):
    """Parse human-readable rates and grouped decimal counters on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceHumanReadableResult:
        """Read the selected interface without scaling the reported rates."""
        lines = cli_lines(output)
        if not lines or not (header := _STATUS.fullmatch(lines[0])):
            raise ValueError(f"Expected interface status: {lines[:1]}")
        name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
        entry: dict = {
            "status": header[2],
            "line_protocol": header[3],
            "line_protocol_reason": header[4],
        }
        counters: dict = {}
        for line in lines[1:]:
            fields = _read_line(line, entry)
            dest = entry
            if fields is None:
                fields = _counts(line)
                dest = counters
            if fields.keys() & dest.keys():
                raise ValueError(f"Duplicate interface row: {line}")
            dest.update(fields)
        if counters:
            entry["counters"] = counters
        entry = {
            k: v
            for k, v in entry.items()
            if v is not None and (not isinstance(v, str) or not is_unset(v))
        }
        return {"interfaces": {name: cast(HumanReadableInterface, entry)}}
