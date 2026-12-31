"""Parse Alcatel-Lucent AOS 'show interfaces ethernet' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.alcatel_aos._aos_fields import (
    blocks,
    details,
    insert,
    lines,
    port,
    reported,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.alcatel_aos.show_interfaces_ethernet import (
        ShowInterfacesEthernetResultWithNulls,
    )


class FrameCounters(TypedDict, total=False):
    """Frame counters common to receive and transmit sections."""

    unicast_frames: int
    broadcast_frames: int
    multicast_frames: int
    undersize_frames: int
    oversize_frames: int
    lost_frames: int
    error_frames: int


class ReceiveCounters(FrameCounters, total=False):
    """Receive statistics."""

    bytes_received: int
    crc_error_frames: int
    alignment_errors: int


class TransmitCounters(FrameCounters, total=False):
    """Transmit statistics."""

    bytes_xmitted: int
    collided_frames: int
    collisions: int
    late_collisions: int
    exc_collisions: int


class EthernetInterface(TypedDict, total=False):
    """Ethernet properties and directional counters."""

    operational_status: str
    port_down_violation_reason: str
    last_time_link_changed: str
    number_of_status_changes: int
    type: str
    sfp_xfp: str
    interface_type: str
    epp: str
    link_quality: str
    mac_address: str
    bandwidth_megabits: int
    duplex: str
    autonegotiation: int | str
    autonegotiation_modes: list[str]
    long_frame_size_bytes: int
    inter_frame_gap_bytes: int
    loopback_mode: str
    rx: ReceiveCounters
    tx: TransmitCounters


class ShowInterfacesEthernetResult(TypedDict):
    """Ethernet status and counters by interface."""

    interfaces: dict[InterfaceName, EthernetInterface]


_PORT = re.compile(r"Slot/Port\s+(\d+/\d+)\s*:|Chassis/Slot/Port\s*:\s*(\d+/\d+/\d+)")
_DIRECTION = re.compile(r"(Rx|Tx)\s*:")
_STATUS = re.compile(r'Operational Status\s*:\s*([^,]+),\s*"(.*)",?')
_FIELDS = {
    "Operational Status": "operational_status",
    "Port-Down/Violation Reason": "port_down_violation_reason",
    "Last Time Link Changed": "last_time_link_changed",
    "Number of Status Change": "number_of_status_changes",
    "Type": "type",
    "SFP/SFP+/XFP": "sfp_xfp",
    "SFP/XFP": "sfp_xfp",
    "Interface Type": "interface_type",
    "EPP": "epp",
    "Link-Quality": "link_quality",
    "MAC address": "mac_address",
    "BandWidth (Megabits)": "bandwidth_megabits",
    "Duplex": "duplex",
    "Autonegotiation": "autonegotiation",
    "Long Frame Size(Bytes)": "long_frame_size_bytes",
    "Inter Frame Gap(Bytes)": "inter_frame_gap_bytes",
    "loopback mode": "loopback_mode",
}
_NUMBERS = (
    "number_of_status_changes",
    "bandwidth_megabits",
    "long_frame_size_bytes",
    "inter_frame_gap_bytes",
)
_COMMON = {
    "Unicast Frames": "unicast_frames",
    "Broadcast Frames": "broadcast_frames",
    "M-cast Frames": "multicast_frames",
    "UnderSize Frames": "undersize_frames",
    "OverSize Frames": "oversize_frames",
    "Lost Frames": "lost_frames",
    "Error Frames": "error_frames",
}
_COUNTERS = {
    "Rx": {
        **_COMMON,
        "Bytes Received": "bytes_received",
        "CRC Error Frames": "crc_error_frames",
        "Alignments Err": "alignment_errors",
    },
    "Tx": {
        **_COMMON,
        "Bytes Xmitted": "bytes_xmitted",
        "Collided Frames": "collided_frames",
        "Collisions": "collisions",
        "Late collisions": "late_collisions",
        "Exc-Collisions": "exc_collisions",
    },
}


def _properties(rows: list[str]) -> EthernetInterface:
    # Slot/Port prints the reason in quotes after the state. Chassis/Slot/Port
    # gives it its own label. Bandwidth and duplex always share a line.
    fields = []
    for row in rows:
        if match := _STATUS.fullmatch(row):
            fields.extend(
                [
                    f"Operational Status: {match[1]}",
                    f"Port-Down/Violation Reason: {match[2]}",
                ]
            )
        elif row.startswith("Operational Status") and '"' in row:
            raise ValueError(f"Invalid operational status: {row}")
        elif row.startswith("BandWidth"):
            fields.extend(row.removesuffix(",").split(","))
        else:
            fields.append(row)
    entry = cast(EthernetInterface, details(fields, _FIELDS, numbers=_NUMBERS))
    if "autonegotiation" in entry:
        _negotiation(entry)
    return entry


def _negotiation(entry: EthernetInterface) -> None:
    value = str(entry.pop("autonegotiation"))
    match = re.fullmatch(r"([^\s\[\]]+)(?:\s*\[([^\]]*)\])?", value)
    if not match:
        raise ValueError(f"Invalid Autonegotiation: {value}")
    state, modes = match.groups()
    if reported(state):
        entry["autonegotiation"] = int(state) if state.isdecimal() else state
    if modes is not None and (not modes.strip() or reported(modes.strip())):
        entry["autonegotiation_modes"] = modes.split()


def _interface(rows: list[str]) -> EthernetInterface:
    end = next(
        (i for i, row in enumerate(rows) if _DIRECTION.fullmatch(row)), len(rows)
    )
    entry = _properties(rows[:end])
    if end < len(rows):
        seen: set[str] = set()
        for heading, data in blocks(rows[end:], _DIRECTION):
            if heading[1] in seen:
                raise ValueError(f"Duplicate counter section: {heading[0]}")
            seen.add(heading[1])
            if not data:
                raise ValueError(f"Missing counters: {heading[0]}")
            labels = _COUNTERS[heading[1]]
            counters = details(
                data, labels, numbers=tuple(labels.values()), paired=True
            )
            if counters:
                insert(cast(dict, entry), heading[1].lower(), counters, heading[0])
    if not entry:
        raise ValueError(f"Missing Ethernet details: {rows}")
    return entry


@register(OS.ALCATEL_AOS, "show interfaces ethernet")
class ShowInterfacesEthernetParser(
    BaseParser[ShowInterfacesEthernetResult, "ShowInterfacesEthernetResultWithNulls"]
):
    """Parse 'show interfaces ethernet'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesEthernetResult:
        """Parse the output of 'show interfaces ethernet'."""
        result = ShowInterfacesEthernetResult(interfaces={})
        for header, rows in blocks(lines(output, cls.command), _PORT):
            name = port(header[1] or header[2], header[0])
            insert(result["interfaces"], name, _interface(rows), header[0])
        return result
