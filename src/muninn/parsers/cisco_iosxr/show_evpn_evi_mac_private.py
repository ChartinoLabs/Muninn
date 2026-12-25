"""Parse IOS-XR 'show evpn evi mac private'."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import Evi, SchemaDoc
from muninn.tags import ParserTag

from .show_evpn_evi_mac_detail import (
    MISSING,
    BindingAddress,
    MacAddress,
    MacEntry,
    add_mac,
    mac_attribute,
    mac_fields,
)

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_evpn_evi_mac_private import (
        ShowEvpnEviMacPrivateResultWithNulls,
    )

BaseField = Annotated[str, SchemaDoc("Field name from the base information line.")]
SidField = Annotated[
    str, SchemaDoc("SID component, either `block`, `node`, `func` or `arg`.")
]


class Event(TypedDict):
    """One event in device order."""

    time: str
    event: str
    flags: list[str]
    marker: NotRequired[str]
    extra_marker: NotRequired[str]


class PrivateEntry(MacEntry):
    """Internal MAC state and event history."""

    base_info: NotRequired[dict[BaseField, str | int]]
    event_count: NotRequired[int]
    events: NotRequired[list[Event]]
    sid_structure: NotRequired[dict[SidField, int]]


PrivateTable = dict[Evi, dict[MacAddress, dict[BindingAddress, PrivateEntry]]]
_FIELDS = {
    "ESI Port Key": "esi_port_key",
    "ESI port key": "esi_port_key",
    "Source": "source",
    "Flush Requested": "flush_requested",
    "Flush Received": "flush_received",
    "SOO Nexthop": "soo_nexthop",
    "BP XCID": "bp_xcid",
    "MAC State": "mac_state",
    "Local Router MAC": "local_router_mac",
    "L3 Label": "l3_label",
    "Object": "object",
    "Ether.Segment": "ethernet_segment",
    "Multi-paths resolved": "multipaths_resolved",
    "Multi-paths local label": "multipaths_local_label",
    "Multi-paths Local Label": "multipaths_local_label",
    "Flush Count": "flush_count",
    "BP IFH": "bp_ifh",
    "Flush Seq ID": "flush_seq_id",
    "Static": "static",
    "Ext Flags": "ext_flags",
    "Stamped XCID": "stamped_xcid",
}


def parse_event(line: str) -> Event:
    """Read an EVPN event with two flags and optional markers."""
    match = re.fullmatch(r"([A-Za-z]{3}\s+\d+ [\d:.]+) (.+)", line)
    if not match:
        raise ValueError(line)
    parts = match[2].rsplit(None, 4)
    if len(parts) != 5:
        raise ValueError(line)
    name, left, right, marker, extra = parts
    left = left.removesuffix(",")
    if not all(re.fullmatch(r"[\da-fA-F]{8}", flag) for flag in (left, right)):
        raise ValueError(line)
    event: Event = {"time": match[1], "event": name, "flags": [left, right]}
    if marker.lower() not in MISSING:
        event["marker"] = marker
    if extra.lower() not in MISSING:
        event["extra_marker"] = extra
    return event


def _history(entry: PrivateEntry, line: str) -> None:
    if line.startswith("Base info:"):
        match = re.fullmatch(
            r"Base info: version=(\S+), flags=(\S+), type=(\d+), reserved=(\d+)", line
        )
        if not match:
            raise ValueError(line)
        entry["base_info"] = {
            "version": match[1],
            "flags": match[2],
            "type": int(match[3]),
            "reserved": int(match[4]),
        }
    elif line.startswith("EVPN MAC event history"):
        match = re.fullmatch(r"EVPN MAC event history\s+\[Num events: (\d+)\]", line)
        if not match:
            raise ValueError(line)
        entry["event_count"] = int(match[1])
        if entry["event_count"] == 0:
            entry.setdefault("events", [])
    elif re.match(r"^[A-Za-z]{3}\s+\d+ \d+:", line) and re.search(
        r"\s[\da-fA-F]{8},?(?:\s|$)", line
    ):
        entry.setdefault("events", []).append(parse_event(line))


def _private_attribute(entry: PrivateEntry, line: str) -> None:
    key, _, value = line.partition(":")
    key, value = key.strip(), value.strip()
    if value.lower() in MISSING:
        return
    if key in _FIELDS:
        numeric = value.isdigit() and _FIELDS[key] != "esi_port_key"
        entry.setdefault("attributes", {})[_FIELDS[key]] = (
            int(value) if numeric else value
        )
    elif key == "MAC Producers":
        match = re.fullmatch(r"(\S+) \(Best: (\S+)\)", value)
        if not match:
            raise ValueError(line)
        entry.setdefault("attributes", {}).update(
            mac_producers=match[1], best_producer=match[2]
        )
    elif key == "SID flags":
        flags, behavior = value.split(", Endpt behavior: ")
        entry.setdefault("attributes", {}).update(
            sid_flags=int(flags), endpoint_behavior=int(behavior)
        )
    elif key == "Transposition (len, offset)":
        length, offset = map(int, value.split(","))
        entry.setdefault("attributes", {}).update(
            transposition_length=length, transposition_offset=offset
        )
    else:
        mac_attribute(entry, key, value)


def _details(entry: PrivateEntry, lines: list[str]) -> None:
    pending_sid = False
    for line in lines:
        if line.startswith("SID struct:"):
            pending_sid = True
        elif re.match(r"^\d+\s", line):
            if not pending_sid:
                raise ValueError(line)
            pending_sid = False
            entry["sid_structure"] = dict(
                zip(
                    ("block", "node", "func", "arg"),
                    map(int, line.split()),
                    strict=True,
                )
            )
        elif (
            line.startswith(("Base info:", "EVPN MAC event history"))
            or "event_count" in entry
            or "events" in entry
        ):
            _history(entry, line)
        else:
            _private_attribute(entry, line)
    if pending_sid:
        raise ValueError("Missing SID structure")


def _block(rows: PrivateTable, lines: list[str], header: str) -> None:
    entry = PrivateEntry()
    encap = sid = ip = ""
    fields = lines[0].split()
    if header.startswith("MAC address"):
        mac, hop, label, vpn = fields
        for line in lines[1:]:
            if line.startswith("IP Address"):
                ip = line.partition(":")[2].strip()
    elif header.startswith("EVI "):
        vpn, mac, ip, hop, label = fields
    elif header.endswith("SID"):
        vpn, encap, mac, ip, hop, label, sid = fields
    else:
        vpn, encap, mac, ip, hop, label = fields
    mac_fields(entry, hop, label, encap, sid)
    _details(entry, lines[1:])
    add_mac(rows, vpn, mac, ip, entry)


@register(OS.CISCO_IOSXR, r"show evpn evi vpn-id (?P<vpn_id>\d+) mac private")
@register(OS.CISCO_IOSXR, "show evpn evi mac private")
class ShowEvpnEviMacPrivateParser(
    BaseParser[PrivateTable, "ShowEvpnEviMacPrivateResultWithNulls"]
):
    """Parse evpn evi mac private output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> PrivateTable:
        """Extract evpn evi mac private data."""
        rows: PrivateTable = {}
        header = ""
        block: list[str] = []
        for raw in output.splitlines():
            line = raw.strip()
            if "MAC address" in line and "Nexthop" in line:
                if block:
                    _block(rows, block, header)
                    block = []
                header = line
            elif block and re.fullmatch(r"\d+(?:\s+\d+){3}", line):
                block.append(line)
            elif re.match(r"^(?:\d+\s|[a-fA-F\d]{4}\.)", line):
                if block:
                    _block(rows, block, header)
                block = [line]
            elif block and line:
                block.append(line)
        if block:
            _block(rows, block, header)
        if not rows and not header:
            raise ValueError("Missing private MAC table")
        return rows
