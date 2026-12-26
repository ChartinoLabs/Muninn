"""Parse IOS-XE platform packet trace details."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_unset
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.parsers.iosxe.show_platform_packet_trace_all import (
    PacketNumber,
    TimestampEntry,
)
from muninn.parsers.iosxe.show_platform_packet_trace_summary import ReasonEntry
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_packet_trace_packet import (
        ShowPlatformPacketTracePacketResultWithNulls,
    )


FeatureField = Annotated[str, SchemaDoc("Field label within the traced feature.")]


class TcpEvent(TypedDict):
    """IOSd TCP event with endpoints, sequence and window information."""

    name: str
    direction: str
    state: str
    source: str
    destination: str
    seq: NotRequired[int]
    data: NotRequired[int]
    ack: NotRequired[int]
    flags: NotRequired[str]
    win: NotRequired[int]


class Classification(TypedDict):
    """Source and destination endpoints in a ZBFW classification."""

    src: str
    dst: str


class Feature(TypedDict):
    """One occurrence of a feature in processing order."""

    feature: str
    fields: NotRequired[dict[FeatureField, str | int | bool]]
    classification: NotRequired[Classification]
    message: NotRequired[str]
    tcp: NotRequired[TcpEvent]


class Packet(TypedDict):
    """Packet summary, ordered feature traces, and hexadecimal packet copies."""

    cbug_id: int
    input: NotRequired[str]
    output: NotRequired[str]
    state: str
    reason: NotRequired[ReasonEntry]
    state_detail: NotRequired[str]
    timestamp: NotRequired[TimestampEntry]
    path_trace: NotRequired[list[Feature]]
    iosd_path_flow: NotRequired[list[Feature]]
    packet_copy_in: NotRequired[list[str]]
    packet_copy_out: NotRequired[list[str]]


class ShowPlatformPacketTracePacketResult(TypedDict):
    """Detailed traces keyed by packet number."""

    packets: dict[PacketNumber, Packet]


_HEADER = r"Packet:\s+(\d+)\s+CBUG ID:\s+(\d+)"
_TIME = r"\s*:\s*(\d+) ns \(([^)]+)\)"
_INTERFACES = {"Input", "Output", "Interface", "Input interface", "Egress interface"}
_FIELD = r"([\w.() -]+?(?:ID:Name)?)\s*:(?:\s+(.+))?"
_TCP = (
    rf"(tcp\d+):\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+seq {NUMBER}"
    rf"(?: DATA {NUMBER})? ACK {NUMBER}(?: (\S+))?\s+WIN {NUMBER}"
)


def _tcp(row: re.Match[str]) -> TcpEvent:
    event = TcpEvent(
        name=row[1],
        direction=row[2],
        state=row[3],
        source=row[4],
        destination=row[5],
    )
    if row[6]:
        event["seq"] = int(row[6])
    if row[8]:
        event["ack"] = int(row[8])
    if row[10]:
        event["win"] = int(row[10])
    if row[7]:
        event["data"] = int(row[7])
    if row[9] and not is_unset(row[9]):
        event["flags"] = row[9]
    return event


def _value(label: str, value: str) -> str | int | bool:
    if label in _INTERFACES:
        return canonical_interface_name(value, os=OS.CISCO_IOSXE)
    if label.casefold().endswith(" name"):
        return value
    if value.isdecimal():
        return int(value)
    if value.casefold() in {"true", "false"}:
        return value.casefold() == "true"
    return value


def _feature(name: str, rows: list[str]) -> Feature:
    lines = Lines("\n".join(rows))
    feature = Feature(feature=name)
    seen: set[str] = set()
    while lines.rows:
        if row := lines.take(_TCP):
            add(cast(dict, feature), "tcp", _tcp(row), row[0])
        elif row := lines.take(r"Packet (?:Rcvd From|Enqueued in) .+"):
            add(cast(dict, feature), "message", row[0], row[0])
        elif lines.take("Classification:"):
            classification = Classification(
                src=lines.expect(r"Src\s*:\s*(\S+)")[1],
                dst=lines.expect(r"Dst\s*:\s*(\S+)")[1],
            )
            add(
                cast(dict, feature), "classification", classification, "Classification:"
            )
        else:
            row = lines.expect(_FIELD)
            label = " ".join(row[1].split())
            if label in seen or re.fullmatch(r"tcp\d+", label):
                raise ValueError(f"Invalid or repeated feature field: {row[0]}")
            seen.add(label)
            if not is_unset(row[2] or "") and row[2] != "<unknown>":
                feature.setdefault("fields", {})[label] = _value(label, row[2])
    if not rows:
        raise ValueError(f"Missing data for feature: {name}")
    return feature


def _features(rows: list[str]) -> list[Feature]:
    if not rows:
        raise ValueError("Missing packet features")
    return [
        _feature(header[1], body) for header, body in blocks(rows, r"Feature:\s+(.+)")
    ]


def _summary(cbug_id: int, rows: list[str]) -> Packet:
    lines = Lines("\n".join(rows))
    input_name = lines.value(r"Input\s*:\s*(.*)")
    output_name = lines.value(r"Output\s*:\s*(.*)")
    state = lines.expect(r"State\s*:\s*(\S+)(?:\s+(.+))?")
    entry = Packet(cbug_id=cbug_id, state=state[1])
    if lines.take("Timestamp"):
        start = lines.expect("Start" + _TIME)
        stop = lines.expect("Stop" + _TIME)
        entry["timestamp"] = TimestampEntry(
            start_ns=int(start[1]),
            start_utc=start[2],
            stop_ns=int(stop[1]),
            stop_utc=stop[2],
        )
    lines.finish()
    if input_name and input_name != "<unknown>":
        entry["input"] = canonical_interface_name(input_name, os=OS.CISCO_IOSXE)
    if output_name and output_name != "<unknown>":
        entry["output"] = canonical_interface_name(output_name, os=OS.CISCO_IOSXE)
    if state[2]:
        if reason := re.fullmatch(r"(\d+)\s+\((.+)\)", state[2]):
            entry["reason"] = ReasonEntry(code=int(reason[1]), text=reason[2])
        else:
            entry["state_detail"] = state[2]
    return entry


def _copy(rows: list[str]) -> list[str]:
    if not rows:
        raise ValueError("Empty packet copy")
    for row in rows:
        if not re.fullmatch(
            r"[\da-fA-F]{2}(?:[\da-fA-F]{2})*(?:\s+(?:[\da-fA-F]{2})+)*", row
        ):
            raise ValueError(f"Invalid packet copy: {row}")
    return rows


_SECTION = rf"Summary|Path Trace|IOSd Path Flow: {_HEADER}|Packet Copy (?:In|Out)"


def _packet(header: re.Match[str], rows: list[str]) -> Packet:
    sections = blocks(rows, _SECTION)
    first, summary = next(sections, (None, []))
    if first is None or first[0] != "Summary":
        raise ValueError(f"Missing summary: {header[0]}")
    entry = _summary(int(header[2]), summary)
    for section, body in sections:
        if section[0] == "Path Trace" and "path_trace" not in entry:
            entry["path_trace"] = _features(body)
        elif section[1] and section.groups() == header.groups():
            add(cast(dict, entry), "iosd_path_flow", _features(body), section[0])
        elif section[0].startswith("Packet Copy "):
            key = section[0].lower().replace(" ", "_")
            add(cast(dict, entry), key, _copy(body), section[0])
        else:
            raise ValueError(f"Unexpected packet section: {section[0]}")
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show platform packet-trace packet (?P<packet_id>\d+)",
    doc_template="show platform packet-trace packet <packet-id>",
)
@register(OS.CISCO_IOSXE, "show platform packet-trace packet all")
class ShowPlatformPacketTracePacketParser(
    BaseParser[
        ShowPlatformPacketTracePacketResult,
        "ShowPlatformPacketTracePacketResultWithNulls",
    ]
):
    """Parse platform packet trace details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformPacketTracePacketResult:
        """Read packet trace details from the CLI output."""
        packets: dict[str, Packet] = {}
        for header, rows in blocks(cli_lines(output), _HEADER):
            add(packets, header[1], _packet(header, rows), header[0])
        if not packets:
            raise ValueError("No traced packets")
        return ShowPlatformPacketTracePacketResult(packets=packets)
