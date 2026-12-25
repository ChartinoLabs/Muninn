"""Parse IOS-XE show device-tracking counters output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import NUMBER, counts, report_lines
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_device_tracking_counters import (
        ShowDeviceTrackingCountersResultWithNulls,
    )


Protocol = Annotated[str, SchemaDoc("Protocol or probe type.")]
MessageName = Annotated[str, SchemaDoc("Protocol message name.")]
Feature = Annotated[str, SchemaDoc("Feature dropping the message.")]
Reason = Annotated[str, SchemaDoc("Reason for the drop.")]
Fault = Annotated[str, SchemaDoc("Fault name.")]


class ProtocolCounts(TypedDict):
    """Named message counts, or a count without a message name."""

    messages: NotRequired[dict[MessageName, int]]
    count: NotRequired[int]


MessageTable = dict[Protocol, ProtocolCounts]


class MessageDrops(TypedDict):
    """Dropped messages and counts by reason."""

    total_dropped: NotRequired[int]
    reasons: NotRequired[dict[Reason, int]]


class FeatureDrops(TypedDict):
    """Drops with or without a protocol and message breakdown."""

    protocols: NotRequired[dict[Protocol, dict[MessageName, MessageDrops]]]
    total_dropped: NotRequired[int]


class ShowDeviceTrackingCountersResult(TypedDict):
    """Message counters for one VLAN or interface."""

    vlan: NotRequired[int]
    interface: NotRequired[str]
    received: NotRequired[MessageTable]
    received_broadcast_multicast: NotRequired[MessageTable]
    bridged: NotRequired[MessageTable]
    broadcast_multicast_converted_to_unicast: NotRequired[MessageTable]
    probe: NotRequired[MessageTable]
    limited_broadcast_to_local: NotRequired[MessageTable]
    dropped: NotRequired[dict[Feature, FeatureDrops]]
    faults: NotRequired[dict[Fault, int]]


_SECTIONS = {
    "Received messages on": "received",
    "Received Broadcast/Multicast messages on": "received_broadcast_multicast",
    "Bridged messages from": "bridged",
    "Broadcast/Multicast converted to unicast messages from": (
        "broadcast_multicast_converted_to_unicast"
    ),
    "Probe message on": "probe",
    "Limited Broadcast to Local message on": "limited_broadcast_to_local",
    "Dropped messages on": "dropped",
    "Faults on": "faults",
}
_COUNT = rf"([^:\s\[\]]+)\s*\[({NUMBER})\]"


def _scope(result: ShowDeviceTrackingCountersResult, row: re.Match[str]) -> None:
    if row[2].startswith("vlan "):
        vlan = int(row[2].split()[1])
        if result and result.get("vlan") != vlan:
            raise ValueError(f"Unexpected VLAN: {row[0]}")
        result["vlan"] = vlan
    else:
        interface = canonical_interface_name(row[2], os=OS.CISCO_IOSXE)
        if result and result.get("interface") != interface:
            raise ValueError(f"Unexpected interface: {row[0]}")
        result["interface"] = interface


def _messages(lines: Lines) -> MessageTable:
    lines.expect(r"(?:Protocol|Type)\s+Protocol message")
    table: MessageTable = {}
    while lines.next_line and not lines.next_line.endswith(":"):
        row = lines.expect(r"([^:\s\[\]]+)(?:\s+(.+))?")
        if row[1] in table:
            raise ValueError(f"Repeated protocol: {row[0]}")
        entry = ProtocolCounts()
        if row[2] and (unnamed := re.fullmatch(rf"--\[({NUMBER})\]", row[2])):
            if unnamed[1].isdecimal():
                entry["count"] = int(unnamed[1])
        else:
            entry["messages"] = _counts(row[0], row[2] or "")
        table[row[1]] = entry
    return table


def _counts(line: str, text: str) -> dict[str, int]:
    values: dict[str, str] = {}
    for token in re.split(r"(?<=\])\s+", text) if text else ():
        match = re.fullmatch(_COUNT, token)
        if not match or match[1] in values or match[1] == "--":
            raise ValueError(f"Invalid message counts: {line}")
        values[match[1]] = match[2]
    return counts(values)


def _faults(lines: Lines) -> dict[str, int]:
    faults: dict[str, str] = {}
    while lines.next_line and not lines.next_line.endswith(":"):
        row = lines.expect(_COUNT)
        if row[1] in faults:
            raise ValueError(f"Duplicate fault: {row[0]}")
        faults[row[1]] = row[2]
    return counts(faults)


def _record_drop(
    lines: Lines, messages: dict[str, MessageDrops], name: str, total: str, line: str
) -> None:
    if name in messages:
        raise ValueError(f"Duplicate dropped message: {line}")
    entry = MessageDrops()
    if total.isdecimal():
        entry["total_dropped"] = int(total)
    reasons: dict[str, str] = {}
    while row := lines.take(rf"reason:\s+(\S.*?)\s*\[({NUMBER})\]"):
        if row[1] in reasons:
            raise ValueError(f"Duplicate reason: {row[0]}")
        reasons[row[1]] = row[2]
    if reasons:
        entry["reasons"] = counts(reasons)
    messages[name] = entry


def _drops(lines: Lines) -> dict[str, FeatureDrops]:
    lines.expect(r"Feature\s+Protocol Msg \[Total dropped\]")
    drops: dict[str, FeatureDrops] = {}
    totals: set[str] = set()
    while lines.next_line and not lines.next_line.endswith(":"):
        row = lines.expect(r"([^:]+):\s+(\S+)\s+" + _COUNT)
        feature, protocol, name, total = row.groups()
        if feature == "reason" or (protocol == "--") != (name == "--"):
            raise ValueError(f"Invalid drop: {row[0]}")
        entry = drops.setdefault(feature, {})
        if protocol == name == "--":
            if feature in totals:
                raise ValueError(f"Duplicate feature total: {row[0]}")
            totals.add(feature)
            if total.isdecimal():
                entry["total_dropped"] = int(total)
            continue
        messages = entry.setdefault("protocols", {}).setdefault(protocol, {})
        _record_drop(lines, messages, name, total, row[0])
        # Continuations inherit the last printed feature and protocol.
        while more := lines.take(_COUNT):
            _record_drop(lines, messages, more[1], more[2], more[0])
    return drops


_VLAN_COMMAND = r"show device-tracking counters vlan (?P<vlan>\d+)"


_INTERFACE_COMMAND = (
    rf"show device-tracking counters interface (?P<interface>{INTERFACE_ARGUMENT})"
)


@register(
    OS.CISCO_IOSXE,
    _VLAN_COMMAND,
    doc_template="show device-tracking counters vlan <vlan>",
)
@register(
    OS.CISCO_IOSXE,
    _INTERFACE_COMMAND,
    doc_template="show device-tracking counters interface <interface>",
)
class ShowDeviceTrackingCountersParser(
    BaseParser[
        ShowDeviceTrackingCountersResult, "ShowDeviceTrackingCountersResultWithNulls"
    ]
):
    """Parse show device-tracking counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDeviceTrackingCountersResult:
        """Read the CLI output."""
        lines = report_lines(output, f"{_VLAN_COMMAND}|{_INTERFACE_COMMAND}")
        result = ShowDeviceTrackingCountersResult()
        while lines.next_line:
            row = lines.expect(rf"(.+?) (vlan \d+|{INTERFACE_NAME})\s*:")
            _scope(result, row)
            field = _SECTIONS.get(row[1])
            if not field or field in result:
                raise ValueError(f"Unexpected counter section: {row[0]}")
            if field == "dropped":
                result["dropped"] = _drops(lines)
            elif field == "faults":
                result["faults"] = _faults(lines)
            else:
                cast(dict[str, MessageTable], result)[field] = _messages(lines)
        return result
